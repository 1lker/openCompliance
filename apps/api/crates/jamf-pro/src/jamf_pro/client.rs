//! Read-only calls to one Jamf Pro server: OAuth2 client credentials (`POST /api/v1/oauth/token`)
//! and sequential paginated reads of `GET /api/v4/computers-inventory`. The client secret and
//! bearer token stay in memory: they are never stored, returned, or logged.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_connectors::http_support::build_server_client;
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header};
use serde::{Deserialize, Deserializer};
use tokio::time::Instant;
use url::Url;

use super::rules::{Application, Computer, SourceError};

/// Lowest Jamf Pro version where every endpoint this connector calls exists:
/// - `POST /api/v1/oauth/token` (available from v11.12.0; HTTP 404 in v10.49.0–v11.11.0):
///   <https://developer.jamf.com/jamf-pro/v11.12.0/reference/postoauthtoken>
/// - `GET /api/v4/computers-inventory` (available from v11.30.0; HTTP 404 in v11.29.0):
///   <https://developer.jamf.com/jamf-pro/v11.30.0/reference/get_v4-computers-inventory>
pub const MIN_JAMF_PRO_VERSION: &str = "11.30.0";

/// Token endpoint of the Jamf Pro API (`grant_type=client_credentials`).
/// Source: <https://developer.jamf.com/jamf-pro/reference/postoauthtoken>
/// Versioned availability (v11.12.0+):
/// <https://developer.jamf.com/jamf-pro/v11.12.0/reference/postoauthtoken>
pub const TOKEN_PATH: &str = "/api/v1/oauth/token";

/// Managed computer inventory endpoint of the Jamf Pro API v4.
/// Source: <https://developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory>
/// Versioned availability (v11.30.0+):
/// <https://developer.jamf.com/jamf-pro/v11.30.0/reference/get_v4-computers-inventory>
pub(crate) const INVENTORY_PATH: &str = "/api/v4/computers-inventory";

/// Default page size from the Jamf Pro API v4 computers-inventory reference.
/// Source: <https://developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory>
pub const PAGE_SIZE: u64 = 100;

/// Sections requested from `GET /api/v4/computers-inventory`. Recovery key endpoints are never
/// called and no password or recovery key field is deserialized.
pub(crate) const INVENTORY_SECTIONS: [&str; 7] = [
    "GENERAL",
    "DISK_ENCRYPTION",
    "USER_AND_LOCATION",
    "HARDWARE",
    "GROUP_MEMBERSHIPS",
    "APPLICATIONS",
    "SECURITY",
];

/// Stable sort order for paginated computer inventory reads.
pub(crate) const INVENTORY_SORT: &str = "id:asc";

/// The Jamf Pro API client secret. Its value never prints.
pub struct ClientSecret(String);

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecret(..)")
    }
}

impl ClientSecret {
    /// Trims surrounding whitespace; `None` when empty or containing control characters.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

/// Short-lived OAuth2 bearer token issued by `POST /api/v1/oauth/token` (lifetime configured per
/// API client in seconds and returned in `expires_in`).
/// Its value never prints.
pub struct AccessToken {
    value: header::HeaderValue,
    expires_at: Option<Instant>,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccessToken")
            .finish_non_exhaustive()
    }
}

impl AccessToken {
    fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|exp| Instant::now() >= exp)
    }
}

/// Why `POST /api/v1/oauth/token` failed to issue a bearer token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// Jamf Pro refused the client ID or secret (HTTP 400 or 401 per RFC 6749 §5.2 and Jamf's
    /// `postoauthtoken` reference: invalid, disabled, or revoked client credentials).
    Refused,
    /// Jamf Pro returned HTTP 404 on `POST /api/v1/oauth/token`: the server is below
    /// [`MIN_JAMF_PRO_VERSION`] (or the configured URL does not serve the Jamf Pro API).
    UnsupportedVersion,
    /// Jamf Pro's token endpoint could not be reached, timed out, rate limited the request, or
    /// returned an unexpected non-refusal status (for example HTTP 403, 405, 408, 415, 429, or
    /// 5xx).
    Unavailable,
    /// Jamf Pro's token response was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// One inventory listing as far as it was read: the computers, the reported `totalCount`, and any
/// error that stopped the listing early.
#[derive(Debug)]
pub struct Listing {
    pub items: Vec<Computer>,
    pub expected_total: Option<u64>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InventoryPage {
    total_count: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    results: Vec<RawComputer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawComputer {
    id: String,
    #[serde(default)]
    general: Option<RawGeneral>,
    #[serde(default)]
    hardware: Option<RawHardware>,
    #[serde(default)]
    user_and_location: Option<RawUserAndLocation>,
    #[serde(default)]
    disk_encryption: Option<RawDiskEncryption>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    group_memberships: Vec<RawGroupMembership>,
    #[serde(default)]
    applications: Option<Vec<RawApplication>>,
    #[serde(default)]
    security: Option<RawSecurity>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGeneral {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    report_date: Option<DateTime<Utc>>,
    #[serde(default)]
    remote_management: Option<RawRemoteManagement>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRemoteManagement {
    #[serde(default)]
    managed: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawHardware {
    #[serde(default)]
    serial_number: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSecurity {
    #[serde(default)]
    firewall_enabled: Option<bool>,
    #[serde(default)]
    sip_status: Option<String>,
    #[serde(default)]
    gatekeeper_status: Option<String>,
}

/// `sipStatus` and `gatekeeperStatus` of a Mac whose security section Jamf Pro has not collected.
const NOT_COLLECTED: &str = "NOT_COLLECTED";

impl RawSecurity {
    /// Whether the firewall is on. `firewallEnabled` has no value for "not collected", but the two
    /// statuses beside it do: an off firewall counts only when one of them was collected.
    fn firewall(self) -> Option<bool> {
        let collected = [self.sip_status, self.gatekeeper_status]
            .iter()
            .flatten()
            .any(|status| !status.trim().is_empty() && status.trim() != NOT_COLLECTED);
        self.firewall_enabled.filter(|on| *on || collected)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawUserAndLocation {
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDiskEncryption {
    #[serde(default)]
    boot_partition_encryption_details: Option<RawBootPartitionEncryption>,
    #[serde(default)]
    disk_encryption_configuration_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBootPartitionEncryption {
    #[serde(default)]
    partition_name: Option<String>,
    #[serde(default)]
    partition_file_vault2_state: Option<String>,
    #[serde(default)]
    partition_file_vault2_percent: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGroupMembership {
    group_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawApplication {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    bundle_id: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

impl RawComputer {
    fn into_computer(self) -> Result<Computer, SourceError> {
        let id = self.id.trim().to_owned();
        if id.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        let (name, report_date, managed) = match self.general {
            Some(general) => (
                trimmed(general.name),
                general.report_date,
                general.remote_management.and_then(|rm| rm.managed),
            ),
            None => (None, None, None),
        };
        let serial_number = self.hardware.and_then(|hw| trimmed(hw.serial_number));
        let user_email = self.user_and_location.and_then(|ul| trimmed(ul.email));
        let (partition_name, filevault_state, filevault_percent, encryption_configuration_name) =
            match self.disk_encryption {
                Some(disk) => {
                    let config_name = trimmed(disk.disk_encryption_configuration_name);
                    match disk.boot_partition_encryption_details {
                        Some(boot) => (
                            trimmed(boot.partition_name),
                            trimmed(boot.partition_file_vault2_state),
                            boot.partition_file_vault2_percent,
                            config_name,
                        ),
                        None => (None, None, None, config_name),
                    }
                }
                None => (None, None, None, None),
            };
        let mut group_ids: Vec<String> = self
            .group_memberships
            .into_iter()
            .map(|group| group.group_id.trim().to_owned())
            .filter(|group_id| !group_id.is_empty())
            .collect();
        group_ids.sort_unstable();
        group_ids.dedup();
        let applications = self.applications.map(|apps| {
            let mut mapped: Vec<Application> = apps
                .into_iter()
                .filter_map(|app| {
                    let name = trimmed(app.name);
                    let bundle_id = trimmed(app.bundle_id);
                    if name.is_none() && bundle_id.is_none() {
                        return None;
                    }
                    Some(Application {
                        name,
                        bundle_id,
                        version: trimmed(app.version),
                    })
                })
                .collect();
            mapped.sort();
            mapped.dedup();
            mapped
        });
        Ok(Computer {
            id,
            serial_number,
            name,
            user_email,
            managed,
            report_date,
            partition_name,
            filevault_state,
            filevault_percent,
            encryption_configuration_name,
            group_ids,
            applications,
            firewall_enabled: self.security.and_then(RawSecurity::firewall),
        })
    }
}

/// One Jamf Pro server's API client. Uses sequential pagination (1 connection, well within Jamf's
/// scalability guidance of at most 5 concurrent connections) spaced by measured response time.
pub struct JamfPro {
    client: Client,
    origin: Url,
    page_size: u64,
    backoff_unit: Duration,
}

impl fmt::Debug for JamfPro {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JamfPro")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl JamfPro {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client =
            build_server_client(&origin, REQUEST_TIMEOUT).map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            page_size: PAGE_SIZE,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_page_size(mut self, page_size: u64) -> Self {
        assert!(page_size > 0);
        self.page_size = page_size;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn url(&self, path: &str) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.set_query(None);
        url.set_fragment(None);
        url
    }

    fn inventory_page_url(&self, page: u64) -> Url {
        let mut url = self.url(INVENTORY_PATH);
        let page_text = page.to_string();
        let page_size_text = self.page_size.to_string();
        {
            let mut query = url.query_pairs_mut();
            for section in INVENTORY_SECTIONS {
                query.append_pair("section", section);
            }
            query.append_pair("sort", INVENTORY_SORT);
            query.append_pair("page", &page_text);
            query.append_pair("page-size", &page_size_text);
        }
        url
    }

    /// Exchanges OAuth2 client credentials for a short-lived bearer token.
    pub async fn token(
        &self,
        client_id: &str,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<AccessToken, TokenFailure> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "client_credentials"),
                ("client_id", client_id),
                ("client_secret", secret.expose()),
            ])
            .finish();
        let request = self
            .client
            .post(self.url(TOKEN_PATH))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(body);
        let response = tokio::time::timeout_at(deadline, request.send())
            .await
            .map_err(|_| TokenFailure::Unavailable)?
            .map_err(|_| TokenFailure::Unavailable)?;
        // Jamf's `POST /api/v1/oauth/token` OpenAPI reference
        // (<https://developer.jamf.com/jamf-pro/reference/postoauthtoken>) documents HTTP 200 and
        // HTTP 400 referencing RFC 6749 §5.2 (`invalid_client`), and RFC 6749 §5.2
        // (<https://datatracker.ietf.org/doc/html/rfc6749#section-5.2>) specifies only HTTP 400
        // (Bad Request) and HTTP 401 (Unauthorized, for `invalid_client`) for refused client
        // credentials — never 403. HTTP 404 indicates a server below Jamf Pro 11.30.0 (specifically
        // < 11.12.0 where `/api/v1/oauth/token` did not exist:
        // <https://developer.jamf.com/jamf-pro/v11.12.0/reference/postoauthtoken>) or a
        // misconfigured URL. Other non-2xx statuses (403, 405, 408, 415, 429, 5xx) are reported
        // as non-revoked availability errors.
        let status = response.status();
        match status {
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED => {
                return Err(TokenFailure::Refused);
            }
            StatusCode::NOT_FOUND => return Err(TokenFailure::UnsupportedVersion),
            code if !code.is_success() => return Err(TokenFailure::Unavailable),
            _ => {}
        }
        let bytes = match open_compliance_core::connector_response_limit::read_response_body(
            response,
            Some(deadline),
            None,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                return Err(TokenFailure::ResponseTooLarge);
            }
            Err(
                open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                | open_compliance_core::connector_response_limit::BodyReadError::Transport,
            ) => return Err(TokenFailure::Unavailable),
        };
        let parsed: TokenResponse =
            serde_json::from_slice(&bytes).map_err(|_| TokenFailure::Unavailable)?;
        let access_token = parsed.access_token.trim();
        if access_token.is_empty() {
            return Err(TokenFailure::Unavailable);
        }
        let mut value = header::HeaderValue::from_str(&format!("Bearer {access_token}"))
            .map_err(|_| TokenFailure::Unavailable)?;
        value.set_sensitive(true);
        let expires_at = parsed
            .expires_in
            .filter(|seconds| *seconds > 0)
            .and_then(|seconds| Instant::now().checked_add(Duration::from_secs(seconds)));
        Ok(AccessToken { value, expires_at })
    }

    /// One GET against `GET /api/v4/computers-inventory` with `Retry-After` or exponential backoff
    /// on HTTP 429 while within `deadline` (reusing `BACKOFF_DOUBLINGS` and `BACKOFF_UNIT`).
    /// HTTP 404 reports [`SourceError::UnsupportedVersion`] (server below Jamf Pro 11.30.0;
    /// <https://developer.jamf.com/jamf-pro/v11.30.0/reference/get_v4-computers-inventory>);
    /// HTTP 5xx and other non-OK statuses return [`SourceError::Unavailable`] immediately without
    /// retrying.
    async fn fetch_page(
        &self,
        url: Url,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<(Vec<u8>, Duration), SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let started = Instant::now();
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.value.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            let elapsed = started.elapsed();
            match response.status() {
                StatusCode::OK => {
                    let bytes =
                        match open_compliance_core::connector_response_limit::read_response_body(
                            response,
                            Some(deadline),
                            None,
                        )
                        .await
                        {
                            Ok(bytes) => bytes,
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TooLarge,
                            ) => return Err(SourceError::ResponseTooLarge),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                                | open_compliance_core::connector_response_limit::BodyReadError::Transport,
                            ) => return Err(SourceError::Unavailable),
                        };
                    return Ok((bytes, elapsed));
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::PrivilegeDenied),
                // `GET /api/v4/computers-inventory` exists starting in Jamf Pro 11.30.0 (HTTP 404
                // in v11.29.0):
                // <https://developer.jamf.com/jamf-pro/v11.30.0/reference/get_v4-computers-inventory>
                StatusCode::NOT_FOUND => return Err(SourceError::UnsupportedVersion),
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

    /// Reads every page of `GET /api/v4/computers-inventory`, refreshing the bearer token at most
    /// once on mid-run 401 expiry and stopping with `PaginationGap` whenever a page fails or
    /// `totalCount` is not reached.
    pub async fn list_computers(
        &self,
        client_id: &str,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<Listing, TokenFailure> {
        let mut token = self.token(client_id, secret, deadline).await?;
        let mut items = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut expected_total: Option<u64> = None;
        let mut total_received: u64 = 0;
        let mut page: u64 = 0;

        loop {
            if page > 0 && token.is_expired() {
                match self.token(client_id, secret, deadline).await {
                    Ok(fresh) => token = fresh,
                    Err(TokenFailure::Refused) => {
                        return Ok(Listing {
                            items,
                            expected_total,
                            error: Some(SourceError::Authentication),
                        });
                    }
                    Err(TokenFailure::UnsupportedVersion) => {
                        return Ok(Listing {
                            items,
                            expected_total,
                            error: Some(SourceError::UnsupportedVersion),
                        });
                    }
                    Err(TokenFailure::Unavailable) => {
                        return Ok(Listing {
                            items,
                            expected_total,
                            error: Some(SourceError::Unavailable),
                        });
                    }
                    Err(TokenFailure::ResponseTooLarge) => {
                        return Ok(Listing {
                            items,
                            expected_total,
                            error: Some(SourceError::ResponseTooLarge),
                        });
                    }
                }
            }

            let url = self.inventory_page_url(page);
            let fetched = match self.fetch_page(url.clone(), &token, deadline).await {
                Err(SourceError::Authentication) => {
                    match self.token(client_id, secret, deadline).await {
                        Ok(fresh) => {
                            token = fresh;
                            self.fetch_page(url, &token, deadline).await
                        }
                        Err(TokenFailure::Refused) => Err(SourceError::Authentication),
                        Err(TokenFailure::UnsupportedVersion) => {
                            Err(SourceError::UnsupportedVersion)
                        }
                        Err(TokenFailure::Unavailable) => Err(SourceError::Unavailable),
                        Err(TokenFailure::ResponseTooLarge) => Err(SourceError::ResponseTooLarge),
                    }
                }
                other => other,
            };

            let (bytes, elapsed) = match fetched {
                Ok(page_response) => page_response,
                Err(error) => {
                    let classified = match error {
                        SourceError::PrivilegeDenied
                        | SourceError::Authentication
                        | SourceError::RateLimited
                        | SourceError::ResponseTooLarge => error,
                        other if page == 0 => other,
                        _ => SourceError::PaginationGap,
                    };
                    return Ok(Listing {
                        items,
                        expected_total,
                        error: Some(classified),
                    });
                }
            };

            let parsed: InventoryPage = match serde_json::from_slice(&bytes) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Ok(Listing {
                        items,
                        expected_total,
                        error: Some(if page == 0 {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    });
                }
            };

            if parsed.total_count == 0 && !parsed.results.is_empty() {
                return Ok(Listing {
                    items,
                    expected_total: Some(0),
                    error: Some(SourceError::InvalidResponse),
                });
            }

            expected_total = Some(
                expected_total.map_or(parsed.total_count, |prev| prev.max(parsed.total_count)),
            );
            let expected = expected_total.unwrap_or(0);

            let Ok(page_len) = u64::try_from(parsed.results.len()) else {
                return Ok(Listing {
                    items,
                    expected_total,
                    error: Some(SourceError::InvalidResponse),
                });
            };
            let Some(next_total) = total_received.checked_add(page_len) else {
                return Ok(Listing {
                    items,
                    expected_total,
                    error: Some(SourceError::InvalidResponse),
                });
            };
            total_received = next_total;

            for raw in parsed.results {
                match raw.into_computer() {
                    Ok(computer) => {
                        seen_ids.insert(computer.id.clone());
                        items.push(computer);
                    }
                    Err(error) => {
                        return Ok(Listing {
                            items,
                            expected_total,
                            error: Some(if page == 0 {
                                error
                            } else {
                                SourceError::PaginationGap
                            }),
                        });
                    }
                }
            }

            if expected == 0 {
                return Ok(Listing {
                    items,
                    expected_total,
                    error: None,
                });
            }

            let Some(next_page) = page.checked_add(1) else {
                return Ok(Listing {
                    items,
                    expected_total,
                    error: Some(SourceError::InvalidResponse),
                });
            };
            let Some(next_offset) = next_page.checked_mul(self.page_size) else {
                return Ok(Listing {
                    items,
                    expected_total,
                    error: Some(SourceError::InvalidResponse),
                });
            };

            if next_offset >= expected {
                let unique_count = u64::try_from(seen_ids.len()).unwrap_or(u64::MAX);
                let error = (total_received < expected || unique_count < expected)
                    .then_some(SourceError::PaginationGap);
                return Ok(Listing {
                    items,
                    expected_total,
                    error,
                });
            }

            if page_len == 0 {
                return Ok(Listing {
                    items,
                    expected_total,
                    error: Some(SourceError::PaginationGap),
                });
            }

            // Space sequential page requests by measured response time, bounded by the run
            // deadline (Jamf Pro API scalability best practices).
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !elapsed.is_zero() && elapsed < remaining {
                tokio::time::sleep(elapsed).await;
            }
            page = next_page;
        }
    }
}
