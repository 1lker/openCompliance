//! Strictly read-only MongoDB Atlas Administration API v2 client using OAuth 2.0 Service Account
//! client credentials (`POST /api/oauth/token` -> short-lived Bearer token).
//!
//! - Uses per-resource `Accept: application/vnd.atlas.<yyyy-mm-dd>+json` version headers.
//! - Caches `GET /api/atlas/v2/orgs/{orgId}/settings` once per run (tight 10 cap / 5-per-60s bucket).
//! - Enumerates clusters per project (`/orgs/{orgId}/groups` -> `/clusters` + `/flexClusters`);
//!   never calls deprecated `/serverless`, `privateIpMode`, or `/api/atlas/v2/clusters`.
//! - Never stores, logs, or serializes `ClientSecret` or `BearerToken`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Days, Utc};
use open_compliance_connectors::http::retry_after_header;
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    AccessListEntry, ActivityEvent, Alert, AlertConfig, AlertNotification, ApiKey, AwsKms,
    AzureKeyVault, BackupCopySetting, BackupPolicy, BackupPolicyItem, BackupSchedule,
    BackupSnapshot, Cluster, ClusterReplicationZone, CustomDbRole, CustomDbRoleInherited,
    DatabaseUser, DatabaseUserRole, DatabaseUserScope, EncryptionAtRest, FlexCluster, GcpKms,
    GroupData, GroupSettings, GroupUser, Inputs, NetworkPeer, NonCompliantResource, OrgSettings,
    OrgUser, Parameters, PrivateEndpointService, ProcessArgs, ResourcePolicy, RestoreJob,
    RoleAssignment, ServiceAccount, ServiceAccountSecret, SessionTimeouts, SourceError,
    SupportGrant, TRACKED_WEAKENING_PAIRS, X509Cert,
};
use crate::hr_roster;
use open_compliance_core::http_defaults::REQUEST_TIMEOUT;

pub(crate) const API_ORIGIN: &str = "https://cloud.mongodb.com/";
const TOKEN_PATH: &str = "/api/oauth/token";
const ITEMS_PER_PAGE: usize = 500;
const MAX_PAGES: usize = 200;
const MAX_SECRET_LENGTH: usize = 8192;
const MAX_RATE_LIMIT_RETRIES: usize = 4;

pub(crate) const ACCEPT_2023_01_01: &str = "application/vnd.atlas.2023-01-01+json";
pub(crate) const ACCEPT_2024_08_05: &str = "application/vnd.atlas.2024-08-05+json";
pub(crate) const ACCEPT_2024_11_13: &str = "application/vnd.atlas.2024-11-13+json";
pub(crate) const ACCEPT_2025_02_19: &str = "application/vnd.atlas.2025-02-19+json";

/// OAuth 2.0 Service Account client secret. Never prints, never serializes, and wipes its bytes
/// on drop.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ClientSecret(Vec<u8>);

impl Drop for ClientSecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecret(..)")
    }
}

impl ClientSecret {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        (!trimmed.is_empty()
            && trimmed.len() <= MAX_SECRET_LENGTH
            && trimmed.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(trimmed.as_bytes().to_vec()))
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn from_opened(plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain).ok().and_then(Self::parse)
    }

    pub(crate) fn expose(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

/// Short-lived OAuth 2.0 Bearer access token issued by `/api/oauth/token`. Never prints or
/// serializes, and wipes its bytes on drop.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct BearerToken(Vec<u8>);

impl Drop for BearerToken {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BearerToken(..)")
    }
}

impl BearerToken {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        (!trimmed.is_empty()
            && trimmed.len() <= MAX_SECRET_LENGTH
            && trimmed.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(trimmed.as_bytes().to_vec()))
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let token = std::str::from_utf8(&self.0).map_err(|_| SourceError::Authentication)?;
        let raw = format!("Bearer {token}");
        let res = header::HeaderValue::from_str(&raw).map_err(|_| SourceError::Authentication);
        raw.into_bytes().fill(0);
        let mut value = res?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// Verified MongoDB Atlas organization identity returned by `GET /api/atlas/v2/orgs/{orgId}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrgIdentity {
    pub(crate) id: String,
    pub(crate) name: String,
}

/// One paginated listing result: collected items plus any error that stopped paging early.
#[derive(Debug)]
pub(crate) struct Listing<T> {
    pub(crate) items: Vec<T>,
    pub(crate) error: Option<SourceError>,
}

#[derive(Clone, Copy)]
struct PagedOptions {
    include_count: bool,
    allow_first_page_not_found: bool,
}

/// MongoDB Atlas Administration API v2 client.
#[derive(Clone)]
pub(crate) struct MongodbAtlas {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for MongodbAtlas {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MongodbAtlas")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl MongodbAtlas {
    pub(crate) fn production() -> Result<Self, SourceError> {
        let origin = Url::parse(API_ORIGIN).map_err(|_| SourceError::InvalidResponse)?;
        Self::new(origin)
    }

    pub(crate) fn new(origin: Url) -> Result<Self, SourceError> {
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
            backoff_unit: open_compliance_core::http_defaults::BACKOFF_UNIT,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn build_url(&self, segments: &[&str], query: &[(&str, String)]) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        url.set_path("");
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::InvalidResponse)?;
            for segment in segments {
                if segment.is_empty() || *segment == "." || *segment == ".." {
                    return Err(SourceError::InvalidResponse);
                }
                path.push(segment);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    /// Exchanges OAuth 2.0 Service Account `client_id` + `client_secret` via HTTP Basic auth for
    /// a short-lived Bearer access token (`POST /api/oauth/token`, `grant_type=client_credentials`).
    ///
    /// RFC 7617 Section 2 (<https://www.rfc-editor.org/rfc/rfc7617#section-2>): refuses any
    /// `client_id` containing `:` before Basic-auth encoding.
    /// Atlas OAuth 2.0 reference: <https://www.mongodb.com/docs/atlas/configure-api-access/>.
    pub(crate) async fn exchange_token(
        &self,
        client_id: &str,
        client_secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<BearerToken, SourceError> {
        let client_id = client_id.trim();
        if client_id.is_empty() || client_id.contains(':') {
            return Err(SourceError::Authentication);
        }
        let creds = format!("{client_id}:{}", client_secret.expose());
        let encoded = STANDARD.encode(creds.as_bytes());
        creds.into_bytes().fill(0);
        let header_raw = format!("Basic {encoded}");
        encoded.into_bytes().fill(0);
        let header_res =
            header::HeaderValue::from_str(&header_raw).map_err(|_| SourceError::Authentication);
        header_raw.into_bytes().fill(0);
        let mut auth = header_res?;
        auth.set_sensitive(true);

        let mut url = self.origin.clone();
        url.set_path(TOKEN_PATH);
        url.set_query(None);

        let mut attempts = 0usize;
        let mut saw_rate_limit = false;
        loop {
            let timeout_error = if saw_rate_limit {
                SourceError::RateLimited
            } else {
                SourceError::Unavailable
            };
            if Instant::now() >= deadline {
                return Err(timeout_error);
            }
            let request = self
                .client
                .post(url.clone())
                .header(header::AUTHORIZATION, auth.clone())
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT, "application/json")
                .body("grant_type=client_credentials");
            let response = tokio::time::timeout_at(deadline, request.send())
                .await
                .map_err(|_| timeout_error)?
                .map_err(|_| SourceError::Unavailable)?;

            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                saw_rate_limit = true;
                if attempts >= MAX_RATE_LIMIT_RETRIES {
                    return Err(SourceError::RateLimited);
                }
                let wait = retry_wait(response.headers(), self.backoff_unit, attempts);
                if !sleep_within_deadline(wait, deadline).await {
                    return Err(SourceError::RateLimited);
                }
                attempts = attempts.saturating_add(1);
                continue;
            }
            if status == StatusCode::UNAUTHORIZED {
                return Err(SourceError::Authentication);
            }
            if status == StatusCode::FORBIDDEN {
                return Err(SourceError::PermissionDenied);
            }
            if status == StatusCode::BAD_REQUEST {
                let body = open_compliance_core::connector_response_limit::read_error_body(
                    response,
                    Some(deadline),
                    None,
                )
                .await
                .ok()
                .flatten()
                .unwrap_or_default();
                let parsed: Option<OAuthErrorBody> = serde_json::from_slice(&body).ok();
                return Err(match parsed.as_ref().and_then(|e| e.error.as_deref()) {
                    Some("invalid_scope") => SourceError::PermissionDenied,
                    _ => SourceError::Authentication,
                });
            }
            if !status.is_success() {
                return Err(SourceError::Unavailable);
            }
            let body = match open_compliance_core::connector_response_limit::read_response_body(
                response,
                Some(deadline),
                None,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                    return Err(SourceError::ResponseTooLarge);
                }
                Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut) => {
                    return Err(timeout_error);
                }
                Err(open_compliance_core::connector_response_limit::BodyReadError::Transport) => {
                    return Err(SourceError::Unavailable);
                }
            };
            let parsed: TokenResponse =
                serde_json::from_slice(&body).map_err(|_| SourceError::InvalidResponse)?;
            let token = BearerToken::parse(&parsed.access_token);
            parsed.access_token.into_bytes().fill(0);
            return token.ok_or(SourceError::InvalidResponse);
        }
    }

    async fn get_bytes(
        &self,
        token: &BearerToken,
        url: Url,
        accept: &'static str,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        self.get_bytes_inner(token, url, accept, deadline, false)
            .await
            .map(|bytes| bytes.unwrap_or_default())
    }

    async fn get_bytes_inner(
        &self,
        token: &BearerToken,
        url: Url,
        accept: &'static str,
        deadline: Instant,
        allow_not_found: bool,
    ) -> Result<Option<Vec<u8>>, SourceError> {
        let auth = token.header_value()?;
        let mut attempts = 0usize;
        let mut saw_rate_limit = false;
        loop {
            let timeout_error = if saw_rate_limit {
                SourceError::RateLimited
            } else {
                SourceError::Unavailable
            };
            if Instant::now() >= deadline {
                return Err(timeout_error);
            }
            let request = self
                .client
                .get(url.clone())
                .header(header::AUTHORIZATION, auth.clone())
                .header(header::ACCEPT, accept);
            let response = tokio::time::timeout_at(deadline, request.send())
                .await
                .map_err(|_| timeout_error)?
                .map_err(|_| SourceError::Unavailable)?;

            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                saw_rate_limit = true;
                if attempts >= MAX_RATE_LIMIT_RETRIES {
                    return Err(SourceError::RateLimited);
                }
                let wait = retry_wait(response.headers(), self.backoff_unit, attempts);
                if !sleep_within_deadline(wait, deadline).await {
                    return Err(SourceError::RateLimited);
                }
                attempts = attempts.saturating_add(1);
                continue;
            }
            if allow_not_found && status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            match open_compliance_core::connector_response_limit::read_response_status_first(
                response,
                Some(deadline),
                None,
                |status| matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND),
            )
            .await
            {
                Ok(
                    open_compliance_core::connector_response_limit::CheckedResponseBody::Success(
                        body,
                    ),
                ) => return Ok(Some(body)),
                Ok(
                    open_compliance_core::connector_response_limit::CheckedResponseBody::Error {
                        status,
                        body,
                    },
                ) => {
                    return Err(classify_http_error(
                        status,
                        body.as_deref().unwrap_or_default(),
                    ));
                }
                Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                    return Err(SourceError::ResponseTooLarge);
                }
                Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut) => {
                    return Err(timeout_error);
                }
                Err(open_compliance_core::connector_response_limit::BodyReadError::Transport) => {
                    return Err(SourceError::Unavailable);
                }
            }
        }
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        token: &BearerToken,
        segments: &[&str],
        query: &[(&str, String)],
        accept: &'static str,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        let url = self.build_url(segments, query)?;
        let bytes = self.get_bytes(token, url, accept, deadline).await?;
        serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)
    }

    /// Reads a JSON resource where HTTP 404 is an expected empty state (for example Atlas Infinite
    /// backup schedule/snapshots when Additional Backup Retention `backupEnabled` is `false`),
    /// while still propagating HTTP 401/403/429/5xx and invalid responses.
    pub(crate) async fn get_json_optional<T: DeserializeOwned>(
        &self,
        token: &BearerToken,
        segments: &[&str],
        query: &[(&str, String)],
        accept: &'static str,
        deadline: Instant,
    ) -> Result<Option<T>, SourceError> {
        let url = self.build_url(segments, query)?;
        let Some(bytes) = self
            .get_bytes_inner(token, url, accept, deadline, true)
            .await?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| SourceError::InvalidResponse)
    }

    /// Reads all pages of an Atlas `pageNum`/`itemsPerPage=500` paginated collection that
    /// declares `includeCount` in <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>.
    async fn get_paged<T: DeserializeOwned>(
        &self,
        token: &BearerToken,
        segments: &[&str],
        base_query: &[(&str, String)],
        accept: &'static str,
        deadline: Instant,
    ) -> Listing<T> {
        self.get_paged_inner(
            token,
            segments,
            base_query,
            accept,
            deadline,
            PagedOptions {
                include_count: true,
                allow_first_page_not_found: false,
            },
        )
        .await
    }

    /// Reads all pages of an Atlas `pageNum`/`itemsPerPage=500` paginated collection that does
    /// NOT declare `includeCount` in <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>
    /// (`/orgs/{orgId}/serviceAccounts`, `/groups/{groupId}/serviceAccounts`,
    /// `/groups/{groupId}/mongoDBVersions`). Does not send `includeCount` and does not rely on
    /// `totalCount`.
    async fn get_paged_without_count<T: DeserializeOwned>(
        &self,
        token: &BearerToken,
        segments: &[&str],
        base_query: &[(&str, String)],
        accept: &'static str,
        deadline: Instant,
    ) -> Listing<T> {
        self.get_paged_inner(
            token,
            segments,
            base_query,
            accept,
            deadline,
            PagedOptions {
                include_count: false,
                allow_first_page_not_found: false,
            },
        )
        .await
    }

    async fn get_paged_inner<T: DeserializeOwned>(
        &self,
        token: &BearerToken,
        segments: &[&str],
        base_query: &[(&str, String)],
        accept: &'static str,
        deadline: Instant,
        options: PagedOptions,
    ) -> Listing<T> {
        let mut items = Vec::new();
        let mut expected_total: Option<u64> = None;
        for page_num in 1..=MAX_PAGES {
            let mut query = base_query.to_vec();
            query.push(("pageNum", page_num.to_string()));
            query.push(("itemsPerPage", ITEMS_PER_PAGE.to_string()));
            if options.include_count {
                query.push(("includeCount", "true".to_owned()));
            }

            let url = match self.build_url(segments, &query) {
                Ok(url) => url,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            let allow_not_found = options.allow_first_page_not_found && page_num == 1;
            let bytes = match self
                .get_bytes_inner(token, url, accept, deadline, allow_not_found)
                .await
            {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return Listing { items, error: None },
                Err(error) => {
                    // Preserve authentication, permission, and rate-limit failures on page 2+
                    // so revoked credentials or missing scopes are never hidden as pagination gaps.
                    let classified = if page_num > 1
                        && !matches!(
                            error,
                            SourceError::RateLimited
                                | SourceError::Authentication
                                | SourceError::PermissionDenied
                                | SourceError::ResponseTooLarge
                        ) {
                        SourceError::PaginationGap
                    } else {
                        error
                    };
                    return Listing {
                        items,
                        error: Some(classified),
                    };
                }
            };
            let page: PagedResponse<T> = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    let err = if page_num > 1 {
                        SourceError::PaginationGap
                    } else {
                        SourceError::InvalidResponse
                    };
                    return Listing {
                        items,
                        error: Some(err),
                    };
                }
            };
            let page_count = page.results.len();
            let has_next = page
                .links
                .iter()
                .any(|link| link.rel.eq_ignore_ascii_case("next"));
            items.extend(page.results);

            // The largest total stands: a record deleted between pages lowers the next one and
            // moves a record not read yet onto a page already read.
            expected_total = expected_total.max(page.total_count);
            let total_short = options.include_count
                && expected_total.is_some_and(|total| (items.len() as u64) < total);
            let total_satisfied = options.include_count
                && expected_total.is_some_and(|total| (items.len() as u64) >= total);

            if (has_next || total_short) && page_count == 0 {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            if !has_next && !total_short && (total_satisfied || page_count < ITEMS_PER_PAGE) {
                return Listing { items, error: None };
            }
            if page_num == MAX_PAGES {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
        }
        Listing { items, error: None }
    }

    /// Verifies that the token can read the organization (`GET /api/atlas/v2/orgs/{orgId}`).
    pub(crate) async fn verify_org(
        &self,
        token: &BearerToken,
        org_id: &str,
        deadline: Instant,
    ) -> Result<OrgIdentity, SourceError> {
        let org: WireOrg = self
            .get_json(
                token,
                &["api", "atlas", "v2", "orgs", org_id],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await?;
        let id = if org.id.trim().is_empty() {
            org_id.to_owned()
        } else {
            org.id
        };
        let name = if org.name.trim().is_empty() {
            id.clone()
        } else {
            org.name.trim().to_owned()
        };
        Ok(OrgIdentity { id, name })
    }

    /// Collects all strictly read-only organization, project, cluster, Flex, network, encryption,
    /// backup, policy, event, and alert data for one run. Caches `/orgs/{orgId}/settings` once.
    pub(crate) async fn collect(
        &self,
        token: &BearerToken,
        org_id: &str,
        org_name: &str,
        parameters: Parameters,
        roster: hr_roster::Latest,
        deadline: Instant,
    ) -> Inputs {
        let observed_at = Utc::now();
        let mut inputs = Inputs::empty(org_id, org_name, observed_at);
        inputs.parameters = parameters.normalized();
        let (single_roster, conflicts) = roster.into_parts();
        if let Some(recorded) = single_roster {
            inputs.hr_roster = Some(recorded.roster);
            inputs.hr_roster_provider = Some(recorded.provider);
        }
        inputs.hr_roster_conflicts = conflicts;

        // 1. Organization settings — cached ONCE per run (tight rate-limit bucket: 10 cap, 5/60s).
        match self
            .get_json::<WireOrgSettings>(
                token,
                &["api", "atlas", "v2", "orgs", org_id, "settings"],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await
        {
            Ok(settings) => inputs.org_settings = Some(settings.into_model()),
            Err(error) => inputs.org_settings_error = Some(error),
        }

        // 2. Organization MFA Activity Feed events.
        let mfa_events = self
            .get_paged::<WireActivityEvent>(
                token,
                &["api", "atlas", "v2", "orgs", org_id, "events"],
                &[
                    ("eventType", "ORG_USERS_WITHOUT_MFA".to_owned()),
                    ("eventType", "ALL_ORG_USERS_HAVE_MFA".to_owned()),
                ],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await;
        inputs.mfa_events = mfa_events
            .items
            .into_iter()
            .map(WireActivityEvent::into_model)
            .collect();
        inputs.mfa_events_error = mfa_events.error;

        // 3. Organization users (ACTIVE + PENDING) via v2025-02-19.
        let org_users = self
            .get_paged::<WireOrgUser>(
                token,
                &["api", "atlas", "v2", "orgs", org_id, "users"],
                &[
                    ("orgMembershipStatuses", "ACTIVE".to_owned()),
                    ("orgMembershipStatuses", "PENDING".to_owned()),
                ],
                ACCEPT_2025_02_19,
                deadline,
            )
            .await;
        inputs.org_users = org_users
            .items
            .into_iter()
            .map(WireOrgUser::into_model)
            .collect();
        // An organization always has an owner: an empty list left the users out.
        inputs.org_users_error = org_users.error.or_else(|| {
            inputs
                .org_users
                .is_empty()
                .then_some(SourceError::InvalidResponse)
        });

        // 4. Legacy organization API keys + each key's API access list.
        let api_keys = self
            .get_paged::<WireApiKey>(
                token,
                &["api", "atlas", "v2", "orgs", org_id, "apiKeys"],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await;
        inputs.org_api_keys_error = api_keys.error;
        for wire_key in api_keys.items {
            let mut key = wire_key.into_model();
            let al = self
                .get_paged::<WireAccessListEntry>(
                    token,
                    &[
                        "api",
                        "atlas",
                        "v2",
                        "orgs",
                        org_id,
                        "apiKeys",
                        &key.id,
                        "accessList",
                    ],
                    &[],
                    ACCEPT_2023_01_01,
                    deadline,
                )
                .await;
            key.access_list = al
                .items
                .into_iter()
                .map(WireAccessListEntry::into_model)
                .collect();
            key.access_list_error = al.error;
            inputs.org_api_keys.push(key);
        }

        // 5. Organization Service Accounts + access lists (v2024-08-05).
        // `listOrgServiceAccounts` does not declare `includeCount` in Atlas OpenAPI v2:
        // https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json
        let org_sas = self
            .get_paged_without_count::<WireServiceAccount>(
                token,
                &["api", "atlas", "v2", "orgs", org_id, "serviceAccounts"],
                &[],
                ACCEPT_2024_08_05,
                deadline,
            )
            .await;
        inputs.org_service_accounts_error = org_sas.error;
        for wire_sa in org_sas.items {
            let mut sa = wire_sa.into_model();
            let al = self
                .get_paged::<WireAccessListEntry>(
                    token,
                    &[
                        "api",
                        "atlas",
                        "v2",
                        "orgs",
                        org_id,
                        "serviceAccounts",
                        &sa.client_id,
                        "accessList",
                    ],
                    &[],
                    ACCEPT_2024_08_05,
                    deadline,
                )
                .await;
            sa.access_list = al
                .items
                .into_iter()
                .map(WireAccessListEntry::into_model)
                .collect();
            sa.access_list_error = al.error;
            inputs.org_service_accounts.push(sa);
        }

        // 6. Atlas Resource Policies & non-compliant resources (v2024-08-05, unpaged JSON arrays).
        match self
            .get_json::<Vec<WireResourcePolicy>>(
                token,
                &["api", "atlas", "v2", "orgs", org_id, "resourcePolicies"],
                &[],
                ACCEPT_2024_08_05,
                deadline,
            )
            .await
        {
            Ok(list) => {
                inputs.resource_policies = list
                    .into_iter()
                    .map(WireResourcePolicy::into_model)
                    .collect();
            }
            Err(error) => inputs.resource_policies_error = Some(error),
        }

        match self
            .get_json::<Vec<WireNonCompliantResource>>(
                token,
                &[
                    "api",
                    "atlas",
                    "v2",
                    "orgs",
                    org_id,
                    "nonCompliantResources",
                ],
                &[],
                ACCEPT_2024_08_05,
                deadline,
            )
            .await
        {
            Ok(list) => {
                inputs.non_compliant_resources = list
                    .into_iter()
                    .map(WireNonCompliantResource::into_model)
                    .collect();
            }
            Err(error) => inputs.non_compliant_resources_error = Some(error),
        }

        // 7. Organization security weakening/restoration events over lookback window (filtered
        // by tracked `eventType` values per `listOrgEvents` in
        // https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json).
        let event_window = inputs.parameters.lookback_days.map(|days| {
            let min_date = observed_at
                .checked_sub_days(Days::new(u64::from(days)))
                .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
            (min_date.to_rfc3339(), observed_at.to_rfc3339())
        });
        if let Some((min_date, max_date)) = &event_window {
            let mut query = vec![("minDate", min_date.clone()), ("maxDate", max_date.clone())];
            for (weakening, restoration) in TRACKED_WEAKENING_PAIRS {
                query.push(("eventType", weakening.to_owned()));
                query.push(("eventType", restoration.to_owned()));
            }
            let org_events = self
                .get_paged::<WireActivityEvent>(
                    token,
                    &["api", "atlas", "v2", "orgs", org_id, "events"],
                    &query,
                    ACCEPT_2023_01_01,
                    deadline,
                )
                .await;
            inputs.org_security_events = org_events
                .items
                .into_iter()
                .map(WireActivityEvent::into_model)
                .collect();
            inputs.org_security_events_error = org_events.error;
        }

        // 8. Projects (groups) in organization.
        let groups = self
            .get_paged::<WireGroup>(
                token,
                &["api", "atlas", "v2", "orgs", org_id, "groups"],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await;
        inputs.groups_error = groups.error;

        for wire_group in groups.items {
            let group = self.collect_group(token, wire_group, deadline).await;
            inputs.groups.push(group);
        }

        inputs.observed_at = Utc::now();
        inputs
    }

    async fn collect_group(
        &self,
        token: &BearerToken,
        wire_group: WireGroup,
        deadline: Instant,
    ) -> GroupData {
        let group_id = wire_group.id.clone();
        let mut group = GroupData {
            id: wire_group.id,
            name: if wire_group.name.trim().is_empty() {
                group_id.clone()
            } else {
                wire_group.name
            },
            ..GroupData::default()
        };

        // Project users (v2025-02-19) for GROUP_OWNER visibility.
        let g_users = self
            .get_paged::<WireGroupUser>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "users"],
                &[
                    ("flattenTeams", "true".to_owned()),
                    ("includeOrgUsers", "false".to_owned()),
                ],
                ACCEPT_2025_02_19,
                deadline,
            )
            .await;
        group.users = g_users
            .items
            .into_iter()
            .map(WireGroupUser::into_model)
            .collect();
        group.users_error = g_users.error;

        // Project Service Accounts + their API IP access lists (v2024-08-05).
        // `listGroupServiceAccounts` does not declare `includeCount` in Atlas OpenAPI v2:
        // https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json
        let g_sas = self
            .get_paged_without_count::<WireServiceAccount>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "serviceAccounts"],
                &[],
                ACCEPT_2024_08_05,
                deadline,
            )
            .await;
        group.service_accounts_error = g_sas.error;
        for wire_sa in g_sas.items {
            let mut sa = wire_sa.into_model();
            let al = self
                .get_paged::<WireAccessListEntry>(
                    token,
                    &[
                        "api",
                        "atlas",
                        "v2",
                        "groups",
                        &group_id,
                        "serviceAccounts",
                        &sa.client_id,
                        "accessList",
                    ],
                    &[],
                    ACCEPT_2024_08_05,
                    deadline,
                )
                .await;
            sa.access_list = al
                .items
                .into_iter()
                .map(WireAccessListEntry::into_model)
                .collect();
            sa.access_list_error = al.error;
            group.service_accounts.push(sa);
        }

        // Database users + managed X.509 certificates.
        let db_users = self
            .get_paged::<WireDatabaseUser>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "databaseUsers"],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await;
        group.database_users = db_users
            .items
            .into_iter()
            .map(WireDatabaseUser::into_model)
            .collect();
        group.database_users_error = db_users.error;

        for db_user in &group.database_users {
            if db_user.x509_type.eq_ignore_ascii_case("MANAGED") {
                let certs = self
                    .get_paged::<WireX509Cert>(
                        token,
                        &[
                            "api",
                            "atlas",
                            "v2",
                            "groups",
                            &group_id,
                            "databaseUsers",
                            &db_user.username,
                            "certs",
                        ],
                        &[],
                        ACCEPT_2023_01_01,
                        deadline,
                    )
                    .await;
                if let Some(error) = certs.error {
                    group
                        .user_certs_errors
                        .insert(db_user.username.clone(), error);
                } else {
                    group.user_certs.insert(
                        db_user.username.clone(),
                        certs
                            .items
                            .into_iter()
                            .map(WireX509Cert::into_model)
                            .collect(),
                    );
                }
            }
        }

        // Custom DB roles (unpaged array).
        match self
            .get_json::<Vec<WireCustomDbRole>>(
                token,
                &[
                    "api",
                    "atlas",
                    "v2",
                    "groups",
                    &group_id,
                    "customDBRoles",
                    "roles",
                ],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await
        {
            Ok(roles) => {
                group.custom_db_roles = roles
                    .into_iter()
                    .map(WireCustomDbRole::into_model)
                    .collect();
            }
            Err(error) => group.custom_db_roles_error = Some(error),
        }

        // Project IP access list.
        let ip_al = self
            .get_paged::<WireAccessListEntry>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "accessList"],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await;
        group.ip_access_list = ip_al
            .items
            .into_iter()
            .map(WireAccessListEntry::into_model)
            .collect();
        group.ip_access_list_error = ip_al.error;

        // Dedicated/Free clusters (v2024-08-05) & Flex clusters (v2024-11-13).
        let clusters = self
            .get_paged::<WireCluster>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "clusters"],
                &[],
                ACCEPT_2024_08_05,
                deadline,
            )
            .await;
        group.clusters_error = clusters.error;
        for wire_cluster in clusters.items {
            let mut cluster = wire_cluster.into_model();
            let infinite_without_additional_retention =
                cluster.is_infinite() && cluster.backup_enabled == Some(false);
            // Fetch Cloud Backup snapshots whenever backups are enabled on any non-paused cluster
            // (including M0 Free clusters with the paid backup add-on), and on Atlas Infinite
            // clusters where continuous cloud backups always run even when `backupEnabled`
            // (Additional Backup Retention) is false.
            if !cluster.paused && (cluster.backup_enabled == Some(true) || cluster.is_infinite()) {
                if cluster.is_sharded() {
                    // `listGroupClusterBackupSnapshotShardedClusters` takes no pagination query
                    // parameters per https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json.
                    let segments = [
                        "api",
                        "atlas",
                        "v2",
                        "groups",
                        group_id.as_str(),
                        "clusters",
                        cluster.name.as_str(),
                        "backup",
                        "snapshots",
                        "shardedClusters",
                    ];
                    let res = if infinite_without_additional_retention {
                        self.get_json_optional::<PagedResponse<WireBackupSnapshot>>(
                            token,
                            &segments,
                            &[],
                            ACCEPT_2023_01_01,
                            deadline,
                        )
                        .await
                    } else {
                        self.get_json::<PagedResponse<WireBackupSnapshot>>(
                            token,
                            &segments,
                            &[],
                            ACCEPT_2023_01_01,
                            deadline,
                        )
                        .await
                        .map(Some)
                    };
                    match res {
                        Ok(Some(page)) => {
                            cluster.backup_snapshots = page
                                .results
                                .into_iter()
                                .map(WireBackupSnapshot::into_model)
                                .collect();
                        }
                        Ok(None) => {}
                        Err(error) => cluster.backup_snapshots_error = Some(error),
                    }
                } else {
                    let snaps = self
                        .get_paged_inner::<WireBackupSnapshot>(
                            token,
                            &[
                                "api",
                                "atlas",
                                "v2",
                                "groups",
                                &group_id,
                                "clusters",
                                &cluster.name,
                                "backup",
                                "snapshots",
                            ],
                            &[],
                            ACCEPT_2023_01_01,
                            deadline,
                            PagedOptions {
                                include_count: true,
                                allow_first_page_not_found: infinite_without_additional_retention,
                            },
                        )
                        .await;
                    cluster.backup_snapshots = snaps
                        .items
                        .into_iter()
                        .map(WireBackupSnapshot::into_model)
                        .collect();
                    cluster.backup_snapshots_error = snaps.error;
                }
            }

            if cluster.is_dedicated() && !cluster.paused {
                match self
                    .get_json::<WireProcessArgs>(
                        token,
                        &[
                            "api",
                            "atlas",
                            "v2",
                            "groups",
                            &group_id,
                            "clusters",
                            &cluster.name,
                            "processArgs",
                        ],
                        &[],
                        ACCEPT_2024_08_05,
                        deadline,
                    )
                    .await
                {
                    Ok(args) => cluster.process_args = Some(args.into_model()),
                    Err(error) => cluster.process_args_error = Some(error),
                }

                if cluster.backup_enabled == Some(true) || cluster.is_infinite() {
                    let segments = [
                        "api",
                        "atlas",
                        "v2",
                        "groups",
                        group_id.as_str(),
                        "clusters",
                        cluster.name.as_str(),
                        "backup",
                        "schedule",
                    ];
                    let res = if infinite_without_additional_retention {
                        self.get_json_optional::<WireBackupSchedule>(
                            token,
                            &segments,
                            &[],
                            ACCEPT_2024_08_05,
                            deadline,
                        )
                        .await
                    } else {
                        self.get_json::<WireBackupSchedule>(
                            token,
                            &segments,
                            &[],
                            ACCEPT_2024_08_05,
                            deadline,
                        )
                        .await
                        .map(Some)
                    };
                    match res {
                        Ok(Some(schedule)) => cluster.backup_schedule = Some(schedule.into_model()),
                        Ok(None) => {}
                        Err(error) => cluster.backup_schedule_error = Some(error),
                    }
                }

                // M10+ restoreJobs requires Project Backup Manager; HTTP 403 is expected on
                // ORG_READ_ONLY and becomes SourceError::PermissionDenied (InsufficientEvidence).
                let restores = self
                    .get_paged::<WireRestoreJob>(
                        token,
                        &[
                            "api",
                            "atlas",
                            "v2",
                            "groups",
                            &group_id,
                            "clusters",
                            &cluster.name,
                            "backup",
                            "restoreJobs",
                        ],
                        &[],
                        ACCEPT_2023_01_01,
                        deadline,
                    )
                    .await;
                cluster.restore_jobs = restores
                    .items
                    .into_iter()
                    .map(WireRestoreJob::into_model)
                    .collect();
                cluster.restore_jobs_error = restores.error;
            }
            group.clusters.push(cluster);
        }

        let flex_clusters = self
            .get_paged::<WireFlexCluster>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "flexClusters"],
                &[],
                ACCEPT_2024_11_13,
                deadline,
            )
            .await;
        group.flex_clusters_error = flex_clusters.error;
        for wire_flex in flex_clusters.items {
            let mut flex = wire_flex.into_model();
            let snaps = self
                .get_paged::<WireBackupSnapshot>(
                    token,
                    &[
                        "api",
                        "atlas",
                        "v2",
                        "groups",
                        &group_id,
                        "flexClusters",
                        &flex.name,
                        "backup",
                        "snapshots",
                    ],
                    &[],
                    ACCEPT_2024_11_13,
                    deadline,
                )
                .await;
            flex.backup_snapshots = snaps
                .items
                .into_iter()
                .map(WireBackupSnapshot::into_model)
                .collect();
            flex.backup_snapshots_error = snaps.error;

            let restores = self
                .get_paged::<WireRestoreJob>(
                    token,
                    &[
                        "api",
                        "atlas",
                        "v2",
                        "groups",
                        &group_id,
                        "flexClusters",
                        &flex.name,
                        "backup",
                        "restoreJobs",
                    ],
                    &[],
                    ACCEPT_2024_11_13,
                    deadline,
                )
                .await;
            flex.restore_jobs = restores
                .items
                .into_iter()
                .map(WireRestoreJob::into_model)
                .collect();
            flex.restore_jobs_error = restores.error;
            group.flex_clusters.push(flex);
        }

        // Supported MongoDB versions for this project (`PaginatedAvailableVersionView` ->
        // `MdbAvailableVersion` objects; `getGroupMongoDbVersions` does not declare
        // `includeCount`): https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json
        let versions = self
            .get_paged_without_count::<WireAvailableVersion>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "mongoDBVersions"],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await;
        let unique_versions: BTreeSet<String> = versions
            .items
            .into_iter()
            .filter_map(|item| item.version)
            .map(|version| version.trim().to_owned())
            .filter(|version| !version.is_empty())
            .collect();
        group.supported_mongodb_versions = unique_versions.into_iter().collect();
        group.supported_mongodb_versions_error = versions.error;

        // Private Endpoints and VPC Peering (for projects with M10+ dedicated clusters; never
        // calls deprecated privateIpMode).
        let dedicated_providers: BTreeSet<String> = group
            .clusters
            .iter()
            .filter(|cluster| cluster.is_dedicated())
            .flat_map(|cluster| cluster.cloud_providers.iter().cloned())
            .filter(|provider| matches!(provider.as_str(), "AWS" | "AZURE" | "GCP"))
            .collect();
        if group.clusters.iter().any(|cluster| cluster.is_dedicated()) {
            let providers: Vec<String> = if dedicated_providers.is_empty() {
                vec!["AWS".to_owned(), "AZURE".to_owned(), "GCP".to_owned()]
            } else {
                dedicated_providers.into_iter().collect()
            };
            for provider in &providers {
                match self
                    .get_json::<Vec<WirePrivateEndpointService>>(
                        token,
                        &[
                            "api",
                            "atlas",
                            "v2",
                            "groups",
                            &group_id,
                            "privateEndpoint",
                            provider,
                            "endpointService",
                        ],
                        &[],
                        ACCEPT_2023_01_01,
                        deadline,
                    )
                    .await
                {
                    Ok(endpoints) => {
                        group
                            .private_endpoints
                            .extend(endpoints.into_iter().map(|ep| ep.into_model(provider)));
                    }
                    Err(error) => {
                        if group.private_endpoints_error.is_none() {
                            group.private_endpoints_error = Some(error);
                        }
                    }
                }

                let peers = self
                    .get_paged::<WireNetworkPeer>(
                        token,
                        &["api", "atlas", "v2", "groups", &group_id, "peers"],
                        &[("providerName", provider.clone())],
                        ACCEPT_2023_01_01,
                        deadline,
                    )
                    .await;
                group.network_peers.extend(
                    peers
                        .items
                        .into_iter()
                        .map(|peer| peer.into_model(provider)),
                );
                if let Some(error) = peers.error
                    && group.network_peers_error.is_none()
                {
                    group.network_peers_error = Some(error);
                }
            }
        }

        // Project Encryption at Rest (CMK).
        match self
            .get_json::<WireEncryptionAtRest>(
                token,
                &[
                    "api",
                    "atlas",
                    "v2",
                    "groups",
                    &group_id,
                    "encryptionAtRest",
                ],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await
        {
            Ok(ear) => group.encryption_at_rest = Some(ear.into_model()),
            Err(error) => group.encryption_at_rest_error = Some(error),
        }

        // Alert configs & OPEN alerts.
        let alert_configs = self
            .get_paged::<WireAlertConfig>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "alertConfigs"],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await;
        group.alert_configs = alert_configs
            .items
            .into_iter()
            .map(WireAlertConfig::into_model)
            .collect();
        group.alert_configs_error = alert_configs.error;

        let open_alerts = self
            .get_paged::<WireAlert>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "alerts"],
                &[("status", "OPEN".to_owned())],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await;
        group.open_alerts = open_alerts
            .items
            .into_iter()
            .map(WireAlert::into_model)
            .collect();
        group.open_alerts_error = open_alerts.error;

        // Project settings (AI / Data Explorer).
        match self
            .get_json::<WireGroupSettings>(
                token,
                &["api", "atlas", "v2", "groups", &group_id, "settings"],
                &[],
                ACCEPT_2023_01_01,
                deadline,
            )
            .await
        {
            Ok(settings) => group.settings = Some(settings.into_model()),
            Err(error) => group.settings_error = Some(error),
        }

        group
    }
}

fn classify_http_error(status: StatusCode, body: &[u8]) -> SourceError {
    if status == StatusCode::UNAUTHORIZED {
        return SourceError::Authentication;
    }
    if status == StatusCode::FORBIDDEN {
        return SourceError::PermissionDenied;
    }
    if status == StatusCode::PAYMENT_REQUIRED {
        return SourceError::PlanNotIncluded;
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        return SourceError::RateLimited;
    }
    if status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND {
        if let Ok(err) = serde_json::from_slice::<AtlasErrorBody>(body) {
            let code = err.error_code.unwrap_or_default().to_ascii_uppercase();
            if is_tier_error(&code) {
                return SourceError::PlanNotIncluded;
            }
        }
        return if status == StatusCode::BAD_REQUEST {
            SourceError::InvalidResponse
        } else {
            SourceError::Unavailable
        };
    }
    SourceError::Unavailable
}

/// Matches structured MongoDB Atlas error codes for tier/plan-gated features documented at
/// <https://www.mongodb.com/docs/atlas/reference/api-errors/>. Never matches free-text `detail`
/// substrings, which can contain user-chosen cluster names such as `prod-m10-db` or `flex-billing`.
fn is_tier_error(code: &str) -> bool {
    matches!(
        code,
        "TENANT_CLUSTER_PROCESS_ARGS_NOT_SUPPORTED"
            | "TENANT_CLUSTER_UPDATE_UNSUPPORTED"
            | "CANNOT_USE_ENCRYPTION_AT_REST_TENANT"
            | "NO_FREE_TIER_API"
            | "PROVIDER_BACKUP_NOT_SUPPORTED"
            | "CONTINUOUS_BACKUP_NOT_SUPPORTED_ON"
            | "CONTINUOUS_BACKUP_NOT_SUPPORTED_ON_NEW_CLUSTERS"
            | "CONTINUOUS_BACKUP_NOT_SUPPORTED_ON_NEW_AWS_CLUSTERS"
            | "INVALID_TENANT_BACKUP_ENABLED"
            | "FEATURE_UNSUPPORTED"
            | "UNSUPPORTED_FEATURE"
            | "UNSUPPORTED_FOR_CURRENT_PLAN"
            | "UNSUPPORTED_FOR_CURRENT_CONFIG"
            | "VOLUME_ENCRYPTION_NOT_AVAILABLE"
            | "BILLING_UNSUPPORTED"
    )
}

fn retry_wait(headers: &header::HeaderMap, backoff_unit: Duration, attempts: usize) -> Duration {
    let shift = u32::try_from(attempts.min(16)).unwrap_or(16);
    let backoff = backoff_unit.saturating_mul(1u32 << shift);
    let parsed = retry_after_header(headers, Utc::now());
    match parsed {
        Some(wait) if !wait.is_zero() => wait,
        _ => backoff,
    }
}

async fn sleep_within_deadline(wait: Duration, deadline: Instant) -> bool {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if wait >= remaining {
        return false;
    }
    tokio::time::sleep(wait).await;
    true
}

// =============================================================================
// Wire deserialization types (never hold raw/masked secrets; never name fields `role`)
// =============================================================================

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct OAuthErrorBody {
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AtlasErrorBody {
    #[serde(default)]
    error_code: Option<String>,
}

/// Atlas Admin API v2 paginated envelope (`results` is marked `required` on every `Paginated*`
/// schema in <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>).
#[derive(Deserialize)]
#[serde(
    rename_all = "camelCase",
    bound(deserialize = "T: serde::Deserialize<'de>")
)]
struct PagedResponse<T> {
    results: Vec<T>,
    #[serde(default)]
    links: Vec<WireLink>,
    #[serde(default)]
    total_count: Option<u64>,
}

/// `MdbAvailableVersion` item returned by `GET /api/atlas/v2/groups/{groupId}/mongoDBVersions`
/// (`PaginatedAvailableVersionView` in
/// <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAvailableVersion {
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct WireLink {
    #[serde(default)]
    rel: String,
}

#[derive(Deserialize)]
struct WireOrg {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSessionTimeouts {
    #[serde(default)]
    idle_session_timeout_in_seconds: Option<u32>,
    #[serde(default)]
    absolute_session_timeout_in_seconds: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireOrgSettings {
    #[serde(default)]
    multi_factor_auth_required: Option<bool>,
    #[serde(default)]
    api_access_list_required: Option<bool>,
    #[serde(default)]
    max_service_account_secret_validity_in_hours: Option<u32>,
    #[serde(default)]
    restrict_employee_access: Option<bool>,
    #[serde(default)]
    security_contact: Option<String>,
    #[serde(default)]
    operations_contact: Option<String>,
    #[serde(default, rename = "genAIFeaturesEnabled")]
    gen_ai_features_enabled: Option<bool>,
    #[serde(default)]
    custom_session_timeouts: Option<WireSessionTimeouts>,
}

impl WireOrgSettings {
    fn into_model(self) -> OrgSettings {
        OrgSettings {
            multi_factor_auth_required: self.multi_factor_auth_required,
            api_access_list_required: self.api_access_list_required,
            max_service_account_secret_validity_in_hours: self
                .max_service_account_secret_validity_in_hours,
            restrict_employee_access: self.restrict_employee_access,
            security_contact: self.security_contact,
            operations_contact: self.operations_contact,
            gen_ai_features_enabled: self.gen_ai_features_enabled,
            custom_session_timeouts: self
                .custom_session_timeouts
                .map(|timeouts| SessionTimeouts {
                    idle_session_timeout_in_seconds: timeouts.idle_session_timeout_in_seconds,
                    absolute_session_timeout_in_seconds: timeouts
                        .absolute_session_timeout_in_seconds,
                }),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireOrgUserGroupRole {
    #[serde(default)]
    group_id: String,
    #[serde(default)]
    group_roles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireOrgUserRoles {
    Structured {
        #[serde(default, rename = "orgRoles")]
        org_roles: Vec<String>,
        #[serde(default, rename = "groupRoleAssignments")]
        group_role_assignments: Vec<WireOrgUserGroupRole>,
    },
    Flat(Vec<WireRoleAssignment>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireOrgUser {
    #[serde(default)]
    id: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    org_membership_status: String,
    #[serde(default, rename = "roles")]
    atlas_roles: Option<WireOrgUserRoles>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    last_auth: Option<DateTime<Utc>>,
    #[serde(default)]
    invitation_created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    invitation_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    inviter_username: Option<String>,
}

impl WireOrgUser {
    fn into_model(self) -> OrgUser {
        let mut org_roles = Vec::new();
        let mut group_roles: BTreeMap<String, Vec<String>> = BTreeMap::new();
        match self.atlas_roles {
            Some(WireOrgUserRoles::Structured {
                org_roles: or,
                group_role_assignments,
            }) => {
                org_roles = or;
                for assignment in group_role_assignments {
                    if !assignment.group_id.is_empty() {
                        group_roles
                            .entry(assignment.group_id)
                            .or_default()
                            .extend(assignment.group_roles);
                    }
                }
            }
            Some(WireOrgUserRoles::Flat(flat)) => {
                for assignment in flat {
                    if let Some(group_id) = assignment.group_id {
                        group_roles
                            .entry(group_id)
                            .or_default()
                            .push(assignment.role_name);
                    } else {
                        org_roles.push(assignment.role_name);
                    }
                }
            }
            None => {}
        }
        OrgUser {
            id: self.id,
            username: self.username,
            org_membership_status: self.org_membership_status,
            org_roles,
            group_roles,
            created_at: self.created_at,
            last_auth: self.last_auth,
            invitation_created_at: self.invitation_created_at,
            invitation_expires_at: self.invitation_expires_at,
            inviter_username: self.inviter_username,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRoleAssignment {
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    role_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireApiKey {
    #[serde(default)]
    id: String,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    desc: Option<String>,
    #[serde(default, rename = "roles")]
    atlas_roles: Vec<WireRoleAssignment>,
}

impl WireApiKey {
    fn into_model(self) -> ApiKey {
        ApiKey {
            id: self.id,
            public_key: self.public_key,
            desc: self.desc,
            atlas_roles: self
                .atlas_roles
                .into_iter()
                .map(|assignment| RoleAssignment {
                    org_id: assignment.org_id,
                    group_id: assignment.group_id,
                    role_name: assignment.role_name,
                })
                .collect(),
            access_list: Vec::new(),
            access_list_error: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAccessListEntry {
    #[serde(default)]
    cidr_block: Option<String>,
    #[serde(default)]
    ip_address: Option<String>,
    #[serde(default)]
    aws_security_group: Option<String>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    created: Option<DateTime<Utc>>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    last_used: Option<DateTime<Utc>>,
    #[serde(default)]
    last_used_at: Option<DateTime<Utc>>,
    #[serde(default)]
    delete_after_date: Option<DateTime<Utc>>,
}

impl WireAccessListEntry {
    fn into_model(self) -> AccessListEntry {
        AccessListEntry {
            cidr_block: self.cidr_block,
            ip_address: self.ip_address,
            aws_security_group: self.aws_security_group,
            comment: self.comment,
            created: self.created.or(self.created_at),
            last_used: self.last_used.or(self.last_used_at),
            delete_after_date: self.delete_after_date,
        }
    }
}

/// Intentionally omits `maskedSecretValue` and any raw secret fields.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireServiceAccountSecret {
    #[serde(default)]
    id: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    last_used_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireServiceAccount {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default, rename = "roles")]
    atlas_roles: Vec<String>,
    #[serde(default)]
    secrets: Vec<WireServiceAccountSecret>,
}

impl WireServiceAccount {
    fn into_model(self) -> ServiceAccount {
        ServiceAccount {
            client_id: self.client_id,
            name: self.name,
            created_at: self.created_at,
            atlas_roles: self.atlas_roles,
            secrets: self
                .secrets
                .into_iter()
                .map(|secret| ServiceAccountSecret {
                    id: secret.id,
                    created_at: secret.created_at,
                    expires_at: secret.expires_at,
                    last_used_at: secret.last_used_at,
                })
                .collect(),
            access_list: Vec::new(),
            access_list_error: None,
        }
    }
}

/// `EventViewForOrg` item from `GET /api/atlas/v2/orgs/{orgId}/events`
/// (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>): `created` is required so
/// entries missing `created` fail closed with `SourceError::InvalidResponse`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireActivityEvent {
    #[serde(default)]
    id: String,
    created: DateTime<Utc>,
    #[serde(default)]
    event_type_name: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    api_key_id: Option<String>,
    #[serde(default)]
    remote_address: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
}

impl WireActivityEvent {
    fn into_model(self) -> ActivityEvent {
        ActivityEvent {
            id: self.id,
            created: self.created,
            event_type_name: self.event_type_name,
            username: self.username,
            user_id: self.user_id,
            api_key_id: self.api_key_id,
            remote_address: self.remote_address,
            group_id: self.group_id,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireResourcePolicy {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    last_updated_date: Option<DateTime<Utc>>,
}

impl WireResourcePolicy {
    fn into_model(self) -> ResourcePolicy {
        ResourcePolicy {
            id: self.id,
            name: self.name,
            version: self.version,
            description: self.description,
            last_updated_date: self.last_updated_date,
        }
    }
}

/// `ApiAtlasResourcePolicyMetadataView` element of `resourcePoliciesCausingNonCompliance` on
/// `GET /api/atlas/v2/orgs/{orgId}/nonCompliantResources`
/// (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireViolatedPolicy {
    #[serde(default)]
    resource_policy_id: String,
    #[serde(default)]
    resource_policy_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireNonCompliantResource {
    #[serde(default)]
    resource_id: String,
    #[serde(default)]
    resource_name: String,
    #[serde(default)]
    resource_type: String,
    #[serde(default)]
    resource_policies_causing_non_compliance: Vec<WireViolatedPolicy>,
}

impl WireNonCompliantResource {
    fn into_model(self) -> NonCompliantResource {
        let mut violated_policy_ids = Vec::new();
        let mut violated_policy_names = Vec::new();
        for policy in self.resource_policies_causing_non_compliance {
            let id = policy.resource_policy_id.trim();
            if !id.is_empty() {
                violated_policy_ids.push(id.to_owned());
            }
            if let Some(name) = policy.resource_policy_name {
                let name = name.trim();
                if !name.is_empty() {
                    violated_policy_names.push(name.to_owned());
                }
            }
        }
        NonCompliantResource {
            resource_id: self.resource_id,
            resource_name: self.resource_name,
            resource_type: self.resource_type,
            violated_policy_ids,
            violated_policy_names,
        }
    }
}

#[derive(Deserialize)]
struct WireGroup {
    #[serde(default, alias = "groupId")]
    id: String,
    #[serde(default, alias = "groupName")]
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGroupUser {
    #[serde(default)]
    id: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    org_membership_status: Option<String>,
    #[serde(default, rename = "roles")]
    atlas_roles: Vec<String>,
}

impl WireGroupUser {
    fn into_model(self) -> GroupUser {
        GroupUser {
            id: self.id,
            username: self.username,
            org_membership_status: self.org_membership_status,
            atlas_roles: self.atlas_roles,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDatabaseUserRole {
    #[serde(default)]
    role_name: String,
    #[serde(default)]
    database_name: String,
    #[serde(default)]
    collection_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDatabaseUserScope {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    scope_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDatabaseUser {
    #[serde(default)]
    username: String,
    #[serde(default)]
    database_name: String,
    #[serde(default)]
    x509_type: String,
    #[serde(default, rename = "awsIAMType")]
    aws_iam_type: String,
    #[serde(default)]
    ldap_auth_type: String,
    #[serde(default)]
    oidc_auth_type: String,
    #[serde(default, rename = "roles")]
    atlas_roles: Vec<WireDatabaseUserRole>,
    #[serde(default)]
    scopes: Vec<WireDatabaseUserScope>,
    #[serde(default)]
    delete_after_date: Option<DateTime<Utc>>,
}

impl WireDatabaseUser {
    fn into_model(self) -> DatabaseUser {
        DatabaseUser {
            username: self.username,
            database_name: self.database_name,
            x509_type: self.x509_type,
            aws_iam_type: self.aws_iam_type,
            ldap_auth_type: self.ldap_auth_type,
            oidc_auth_type: self.oidc_auth_type,
            atlas_roles: self
                .atlas_roles
                .into_iter()
                .map(|assigned| DatabaseUserRole {
                    role_name: assigned.role_name,
                    database_name: assigned.database_name,
                    collection_name: assigned.collection_name,
                })
                .collect(),
            scopes: self
                .scopes
                .into_iter()
                .map(|scope| DatabaseUserScope {
                    name: scope.name,
                    scope_type: scope.scope_type,
                })
                .collect(),
            delete_after_date: self.delete_after_date,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCustomDbRoleInherited {
    #[serde(default, rename = "role")]
    inherited_name: String,
    #[serde(default)]
    role_name: String,
    #[serde(default, rename = "db")]
    db_short: String,
    #[serde(default)]
    database_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCustomDbRole {
    #[serde(default)]
    role_name: String,
    #[serde(default)]
    inherited_roles: Vec<WireCustomDbRoleInherited>,
}

impl WireCustomDbRole {
    fn into_model(self) -> CustomDbRole {
        CustomDbRole {
            role_name: self.role_name,
            inherited_roles: self
                .inherited_roles
                .into_iter()
                .map(|inherited| CustomDbRoleInherited {
                    role_name: if inherited.inherited_name.is_empty() {
                        inherited.role_name
                    } else {
                        inherited.inherited_name
                    },
                    database_name: if inherited.db_short.is_empty() {
                        inherited.database_name
                    } else {
                        inherited.db_short
                    },
                })
                .collect(),
        }
    }
}

fn deserialize_id_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(match value {
        serde_json::Value::String(s) => s,
        serde_json::Value::Number(n) => n.to_string(),
        _ => String::new(),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireX509Cert {
    #[serde(default, rename = "_id", deserialize_with = "deserialize_id_string")]
    id: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    not_after: Option<DateTime<Utc>>,
    #[serde(default)]
    subject: Option<String>,
}

impl WireX509Cert {
    fn into_model(self) -> X509Cert {
        X509Cert {
            id: self.id,
            created_at: self.created_at,
            not_after: self.not_after,
            subject: self.subject,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireElectableSpecs {
    #[serde(default)]
    instance_size: Option<String>,
    #[serde(default)]
    node_count: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRegionConfig {
    #[serde(default)]
    provider_name: Option<String>,
    #[serde(default)]
    backing_provider_name: Option<String>,
    #[serde(default)]
    region_name: Option<String>,
    #[serde(default)]
    priority: Option<u32>,
    #[serde(default)]
    electable_specs: Option<WireElectableSpecs>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireReplicationSpec {
    #[serde(default)]
    zone_id: Option<String>,
    #[serde(default)]
    region_configs: Vec<WireRegionConfig>,
}

#[derive(Deserialize)]
struct WireTag {
    #[serde(default)]
    key: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSupportGrant {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    expiration_time: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCluster {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    cluster_type: String,
    #[serde(default)]
    paused: bool,
    #[serde(default)]
    create_date: Option<DateTime<Utc>>,
    #[serde(default)]
    backup_enabled: Option<bool>,
    #[serde(default)]
    pit_enabled: Option<bool>,
    #[serde(default)]
    encryption_at_rest_provider: Option<String>,
    #[serde(default)]
    effective_database_edition: Option<String>,
    #[serde(default, rename = "mongoDBMajorVersion")]
    mongo_db_major_version: Option<String>,
    #[serde(default, rename = "mongoDBVersion")]
    mongo_db_version: Option<String>,
    #[serde(default)]
    feature_compatibility_version: Option<String>,
    #[serde(default)]
    version_release_system: Option<String>,
    #[serde(default)]
    termination_protection_enabled: Option<bool>,
    #[serde(default)]
    redact_client_log_data: Option<bool>,
    #[serde(default)]
    root_cert_type: Option<String>,
    #[serde(default)]
    tags: Vec<WireTag>,
    #[serde(default, rename = "mongoDBEmployeeAccessGrant")]
    employee_access_grant: Option<WireSupportGrant>,
    #[serde(default)]
    replication_specs: Vec<WireReplicationSpec>,
    #[serde(default)]
    effective_replication_specs: Vec<WireReplicationSpec>,
}

impl WireCluster {
    fn into_model(self) -> Cluster {
        let mut tier = String::new();
        let mut provider_names = BTreeSet::new();
        let mut cloud_providers = BTreeSet::new();
        let mut region_names = BTreeSet::new();
        let mut primary_region_names = BTreeSet::new();
        let mut keyed_zone_primaries: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut unkeyed_zone_primaries: Vec<String> = Vec::new();
        let specs = if self.replication_specs.is_empty() {
            &self.effective_replication_specs
        } else {
            &self.replication_specs
        };
        let mut primary_metadata_complete = !specs.is_empty();
        for spec in specs {
            let mut electable_candidates: Vec<(Option<String>, Option<u32>)> = Vec::new();
            for region in &spec.region_configs {
                if let Some(provider) = region.provider_name.as_deref() {
                    let upper = provider.trim().to_ascii_uppercase();
                    if !upper.is_empty() {
                        provider_names.insert(upper.clone());
                        if matches!(upper.as_str(), "AWS" | "AZURE" | "GCP") {
                            cloud_providers.insert(upper);
                        }
                    }
                }
                if let Some(backing) = region.backing_provider_name.as_deref() {
                    let upper = backing.trim().to_ascii_uppercase();
                    if matches!(upper.as_str(), "AWS" | "AZURE" | "GCP") {
                        cloud_providers.insert(upper);
                    }
                }
                let normalized_region = region
                    .region_name
                    .as_deref()
                    .map(|name| name.trim().to_ascii_uppercase())
                    .filter(|name| !name.is_empty());
                if let Some(upper) = normalized_region.clone() {
                    region_names.insert(upper);
                }
                let is_electable = region.electable_specs.as_ref().is_some_and(|electable| {
                    electable.node_count != Some(0) && region.priority != Some(0)
                });
                if is_electable {
                    electable_candidates.push((normalized_region, region.priority));
                }
                if tier.is_empty()
                    && let Some(size) = region
                        .electable_specs
                        .as_ref()
                        .and_then(|specs| specs.instance_size.as_deref())
                {
                    tier = size.trim().to_ascii_uppercase();
                }
            }

            if electable_candidates.is_empty()
                || electable_candidates
                    .iter()
                    .any(|(region_name, _)| region_name.is_none())
            {
                primary_metadata_complete = false;
                continue;
            }
            let distinct_regions: BTreeSet<&str> = electable_candidates
                .iter()
                .filter_map(|(region_name, _)| region_name.as_deref())
                .collect();
            let spec_primary: Option<String> = if distinct_regions.len() == 1 {
                distinct_regions
                    .iter()
                    .next()
                    .map(|sole_region| (*sole_region).to_owned())
            } else if electable_candidates
                .iter()
                .any(|(_, priority)| priority.is_none())
            {
                // Multi-region replicationSpec without priorities on every electable regionConfig:
                // cannot unambiguously identify which region hosts the primary snapshot source.
                None
            } else if let Some(max_priority) = electable_candidates
                .iter()
                .filter_map(|(_, priority)| *priority)
                .max()
            {
                let top_regions: BTreeSet<String> = electable_candidates
                    .into_iter()
                    .filter_map(|(region_name, priority)| {
                        (priority == Some(max_priority))
                            .then_some(region_name)
                            .flatten()
                    })
                    .collect();
                if top_regions.len() == 1 {
                    top_regions.into_iter().next()
                } else {
                    // Tied highest priority across 2+ distinct electable regions leaves the
                    // primary snapshot source region ambiguous; fail closed.
                    None
                }
            } else {
                None
            };

            let Some(primary_region) = spec_primary else {
                primary_metadata_complete = false;
                continue;
            };
            primary_region_names.insert(primary_region.clone());
            let normalized_zone_id = spec
                .zone_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(ToOwned::to_owned);
            if let Some(zone_id) = normalized_zone_id {
                keyed_zone_primaries
                    .entry(zone_id)
                    .or_default()
                    .insert(primary_region);
            } else {
                unkeyed_zone_primaries.push(primary_region);
            }
        }
        let replication_zones: Vec<ClusterReplicationZone> = if primary_metadata_complete {
            let mut zones: Vec<ClusterReplicationZone> = keyed_zone_primaries
                .into_iter()
                .map(|(zone_id, primaries)| ClusterReplicationZone {
                    zone_id: Some(zone_id),
                    primary_region_names: primaries.into_iter().collect(),
                })
                .collect();
            for primary_region in unkeyed_zone_primaries {
                zones.push(ClusterReplicationZone {
                    zone_id: None,
                    primary_region_names: vec![primary_region],
                });
            }
            zones
        } else {
            primary_region_names.clear();
            Vec::new()
        };
        let tags = self
            .tags
            .into_iter()
            .filter(|tag| !tag.key.trim().is_empty())
            .map(|tag| (tag.key, tag.value))
            .collect();
        Cluster {
            id: self.id,
            name: self.name,
            cluster_type: self.cluster_type,
            paused: self.paused,
            create_date: self.create_date,
            tier,
            provider_names: provider_names.into_iter().collect(),
            cloud_providers: cloud_providers.into_iter().collect(),
            region_names: region_names.into_iter().collect(),
            primary_region_names: primary_region_names.into_iter().collect(),
            replication_zones,
            backup_enabled: self.backup_enabled,
            pit_enabled: self.pit_enabled,
            encryption_at_rest_provider: self.encryption_at_rest_provider,
            effective_database_edition: self.effective_database_edition,
            mongo_db_major_version: self.mongo_db_major_version,
            mongo_db_version: self.mongo_db_version,
            feature_compatibility_version: self.feature_compatibility_version,
            version_release_system: self.version_release_system,
            termination_protection_enabled: self.termination_protection_enabled,
            redact_client_log_data: self.redact_client_log_data,
            root_cert_type: self.root_cert_type,
            tags,
            employee_access_grant: self.employee_access_grant.map(|grant| SupportGrant {
                grant_type: grant.grant_type,
                expiration_time: grant.expiration_time,
            }),
            ..Cluster::default()
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireProcessArgs {
    #[serde(default)]
    minimum_enabled_tls_protocol: Option<String>,
    #[serde(default)]
    tls_cipher_config_mode: Option<String>,
    #[serde(default)]
    custom_openssl_cipher_config_tls12: Option<Vec<String>>,
    #[serde(default)]
    custom_openssl_cipher_config_tls13: Option<Vec<String>>,
    #[serde(default)]
    javascript_enabled: Option<bool>,
    #[serde(default)]
    no_table_scan: Option<bool>,
}

impl WireProcessArgs {
    fn into_model(self) -> ProcessArgs {
        ProcessArgs {
            minimum_enabled_tls_protocol: self.minimum_enabled_tls_protocol,
            tls_cipher_config_mode: self.tls_cipher_config_mode,
            custom_openssl_cipher_config_tls12: self
                .custom_openssl_cipher_config_tls12
                .unwrap_or_default(),
            custom_openssl_cipher_config_tls13: self
                .custom_openssl_cipher_config_tls13
                .unwrap_or_default(),
            javascript_enabled: self.javascript_enabled,
            no_table_scan: self.no_table_scan,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFlexBackupSettings {
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFlexProviderSettings {
    #[serde(default)]
    backing_provider_name: Option<String>,
    #[serde(default)]
    region_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFlexCluster {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    create_date: Option<DateTime<Utc>>,
    #[serde(default, rename = "mongoDBVersion")]
    mongo_db_version: Option<String>,
    #[serde(default)]
    version_release_system: Option<String>,
    #[serde(default)]
    termination_protection_enabled: Option<bool>,
    #[serde(default)]
    tags: Vec<WireTag>,
    #[serde(default)]
    backup_settings: Option<WireFlexBackupSettings>,
    #[serde(default)]
    provider_settings: Option<WireFlexProviderSettings>,
}

impl WireFlexCluster {
    fn into_model(self) -> FlexCluster {
        let tags = self
            .tags
            .into_iter()
            .filter(|tag| !tag.key.trim().is_empty())
            .map(|tag| (tag.key, tag.value))
            .collect();
        FlexCluster {
            id: self.id,
            name: self.name,
            create_date: self.create_date,
            mongo_db_version: self.mongo_db_version,
            version_release_system: self.version_release_system,
            termination_protection_enabled: self.termination_protection_enabled,
            tags,
            backup_enabled: self.backup_settings.and_then(|bs| bs.enabled),
            cloud_provider: self
                .provider_settings
                .as_ref()
                .and_then(|ps| ps.backing_provider_name.clone()),
            region_name: self.provider_settings.and_then(|ps| ps.region_name),
            ..FlexCluster::default()
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBackupSnapshot {
    #[serde(default)]
    id: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    finish_time: Option<DateTime<Utc>>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    expiration: Option<DateTime<Utc>>,
    #[serde(default)]
    frequency_type: Option<String>,
    #[serde(default)]
    snapshot_type: Option<String>,
}

impl WireBackupSnapshot {
    fn into_model(self) -> BackupSnapshot {
        BackupSnapshot {
            id: self.id,
            status: self.status,
            created_at: self.created_at,
            finish_time: self.finish_time,
            expires_at: self.expires_at.or(self.expiration),
            frequency_type: self.frequency_type,
            snapshot_type: self.snapshot_type,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBackupPolicyItem {
    #[serde(default)]
    frequency_type: String,
    #[serde(default)]
    frequency_interval: u32,
    #[serde(default)]
    retention_unit: String,
    #[serde(default)]
    retention_value: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBackupPolicy {
    #[serde(default)]
    policy_items: Vec<WireBackupPolicyItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBackupCopySetting {
    #[serde(default)]
    cloud_provider: String,
    #[serde(default)]
    region_name: String,
    #[serde(default)]
    should_copy_oplogs: Option<bool>,
    #[serde(default)]
    zone_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBackupSchedule {
    #[serde(default)]
    restore_window_days: Option<u32>,
    #[serde(default)]
    policies: Vec<WireBackupPolicy>,
    #[serde(default)]
    copy_settings: Vec<WireBackupCopySetting>,
    #[serde(default)]
    auto_export_enabled: Option<bool>,
}

impl WireBackupSchedule {
    fn into_model(self) -> BackupSchedule {
        BackupSchedule {
            restore_window_days: self.restore_window_days,
            policies: self
                .policies
                .into_iter()
                .map(|policy| BackupPolicy {
                    policy_items: policy
                        .policy_items
                        .into_iter()
                        .map(|item| BackupPolicyItem {
                            frequency_type: item.frequency_type,
                            frequency_interval: item.frequency_interval,
                            retention_unit: item.retention_unit,
                            retention_value: item.retention_value,
                        })
                        .collect(),
                })
                .collect(),
            copy_settings: self
                .copy_settings
                .into_iter()
                .map(|copy| BackupCopySetting {
                    cloud_provider: copy.cloud_provider,
                    region_name: copy.region_name,
                    should_copy_oplogs: copy.should_copy_oplogs,
                    zone_id: copy
                        .zone_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|id| !id.is_empty())
                        .map(ToOwned::to_owned),
                })
                .collect(),
            auto_export_enabled: self.auto_export_enabled,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRestoreJob {
    #[serde(default)]
    id: String,
    #[serde(default)]
    delivery_type: String,
    #[serde(default)]
    snapshot_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    restore_finished_date: Option<DateTime<Utc>>,
    #[serde(default)]
    failed: Option<bool>,
    #[serde(default)]
    cancelled: Option<bool>,
}

impl WireRestoreJob {
    fn into_model(self) -> RestoreJob {
        RestoreJob {
            id: self.id,
            delivery_type: self.delivery_type,
            snapshot_id: self.snapshot_id,
            status: self.status,
            finished_at: self.finished_at.or(self.restore_finished_date),
            failed: self.failed,
            cancelled: self.cancelled,
        }
    }
}

/// Intentionally omits `secretAccessKey`, `accessKeyID`, `secret`, and private credentials.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAwsKms {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    valid: Option<bool>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default, rename = "customerMasterKeyID")]
    customer_master_key_id: Option<String>,
    #[serde(default)]
    require_private_networking: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAzureKeyVault {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    valid: Option<bool>,
    #[serde(default)]
    key_vault_name: Option<String>,
    #[serde(default)]
    key_identifier: Option<String>,
    #[serde(default)]
    require_private_networking: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGcpKms {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    valid: Option<bool>,
    #[serde(default, rename = "keyVersionResourceID")]
    key_version_resource_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireEncryptionAtRest {
    #[serde(default)]
    aws_kms: Option<WireAwsKms>,
    #[serde(default)]
    azure_key_vault: Option<WireAzureKeyVault>,
    #[serde(default)]
    google_cloud_kms: Option<WireGcpKms>,
    #[serde(default)]
    enabled_for_search_nodes: Option<bool>,
}

impl WireEncryptionAtRest {
    fn into_model(self) -> EncryptionAtRest {
        EncryptionAtRest {
            aws_kms: self.aws_kms.map(|kms| AwsKms {
                enabled: kms.enabled,
                valid: kms.valid,
                region: kms.region,
                customer_master_key_id: kms.customer_master_key_id,
                require_private_networking: kms.require_private_networking,
            }),
            azure_key_vault: self.azure_key_vault.map(|kv| AzureKeyVault {
                enabled: kv.enabled,
                valid: kv.valid,
                key_vault_name: kv.key_vault_name,
                key_identifier: kv.key_identifier,
                require_private_networking: kv.require_private_networking,
            }),
            google_cloud_kms: self.google_cloud_kms.map(|gcp| GcpKms {
                enabled: gcp.enabled,
                valid: gcp.valid,
                key_version_resource_id: gcp.key_version_resource_id,
            }),
            enabled_for_search_nodes: self.enabled_for_search_nodes,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePrivateEndpointService {
    #[serde(default)]
    id: String,
    #[serde(default)]
    cloud_provider: Option<String>,
    #[serde(default)]
    region_name: Option<String>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    interface_endpoints: Vec<String>,
    #[serde(default)]
    private_endpoints: Vec<String>,
    #[serde(default)]
    service_attachment_names: Vec<String>,
    #[serde(default)]
    endpoint_group_names: Vec<String>,
    #[serde(default)]
    port_mapping_enabled: Option<bool>,
}

impl WirePrivateEndpointService {
    fn into_model(self, fallback_provider: &str) -> PrivateEndpointService {
        PrivateEndpointService {
            id: self.id,
            cloud_provider: self
                .cloud_provider
                .filter(|p| !p.trim().is_empty())
                .unwrap_or_else(|| fallback_provider.to_owned()),
            region_name: self.region_name,
            status: self.status,
            interface_endpoints: self.interface_endpoints,
            private_endpoints: self.private_endpoints,
            service_attachment_names: self.service_attachment_names,
            endpoint_group_names: self.endpoint_group_names,
            port_mapping_enabled: self.port_mapping_enabled,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireNetworkPeer {
    #[serde(default)]
    id: String,
    #[serde(default)]
    provider_name: Option<String>,
    #[serde(default)]
    status_name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    vpc_id: Option<String>,
    #[serde(default)]
    vnet_name: Option<String>,
    #[serde(default)]
    network_name: Option<String>,
}

impl WireNetworkPeer {
    fn into_model(self, fallback_provider: &str) -> NetworkPeer {
        NetworkPeer {
            id: self.id,
            provider_name: self
                .provider_name
                .filter(|p| !p.trim().is_empty())
                .unwrap_or_else(|| fallback_provider.to_owned()),
            status_name: self.status_name,
            status: self.status,
            vpc_id: self.vpc_id,
            vnet_name: self.vnet_name,
            network_name: self.network_name,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAlertNotification {
    #[serde(default)]
    type_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAlertConfig {
    #[serde(default)]
    id: String,
    #[serde(default)]
    event_type_name: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    notifications: Vec<WireAlertNotification>,
}

impl WireAlertConfig {
    fn into_model(self) -> AlertConfig {
        AlertConfig {
            id: self.id,
            event_type_name: self.event_type_name,
            enabled: self.enabled,
            notifications: self
                .notifications
                .into_iter()
                .map(|n| AlertNotification {
                    type_name: n.type_name,
                })
                .collect(),
        }
    }
}

/// `AlertViewForNdsGroup` item from `GET /api/atlas/v2/groups/{groupId}/alerts`
/// (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>): `created` is required so
/// alerts missing `created` fail closed with `SourceError::InvalidResponse`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAlert {
    #[serde(default)]
    id: String,
    #[serde(default)]
    event_type_name: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    status: String,
    created: DateTime<Utc>,
    #[serde(default)]
    updated: Option<DateTime<Utc>>,
    #[serde(default)]
    acknowledged_until: Option<DateTime<Utc>>,
    #[serde(default)]
    acknowledging_username: Option<String>,
}

impl WireAlert {
    fn into_model(self) -> Alert {
        Alert {
            id: self.id,
            event_type_name: self.event_type_name,
            severity: self.severity,
            status: self.status,
            created: self.created,
            updated: self.updated,
            acknowledged_until: self.acknowledged_until,
            acknowledging_username: self.acknowledging_username,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGroupSettings {
    #[serde(default)]
    is_data_explorer_enabled: Option<bool>,
    #[serde(default, rename = "isDataExplorerGenAIFeaturesEnabled")]
    is_data_explorer_gen_ai_features_enabled: Option<bool>,
    #[serde(default, rename = "isDataExplorerGenAISampleDocumentPassingEnabled")]
    is_data_explorer_gen_ai_sample_document_passing_enabled: Option<bool>,
    #[serde(default)]
    is_atlas_home_page_ai_assistant_enabled: Option<bool>,
    #[serde(default)]
    is_cluster_ai_assistant_enabled: Option<bool>,
    #[serde(default)]
    is_native_reranking_enabled: Option<bool>,
    #[serde(default)]
    is_collect_database_specifics_statistics_enabled: Option<bool>,
    #[serde(default)]
    is_performance_advisor_enabled: Option<bool>,
    #[serde(default)]
    is_schema_advisor_enabled: Option<bool>,
    #[serde(default)]
    is_data_validation_enabled: Option<bool>,
}

impl WireGroupSettings {
    fn into_model(self) -> GroupSettings {
        GroupSettings {
            is_data_explorer_enabled: self.is_data_explorer_enabled,
            is_data_explorer_gen_ai_features_enabled: self.is_data_explorer_gen_ai_features_enabled,
            is_data_explorer_gen_ai_sample_document_passing_enabled: self
                .is_data_explorer_gen_ai_sample_document_passing_enabled,
            is_atlas_home_page_ai_assistant_enabled: self.is_atlas_home_page_ai_assistant_enabled,
            is_cluster_ai_assistant_enabled: self.is_cluster_ai_assistant_enabled,
            is_native_reranking_enabled: self.is_native_reranking_enabled,
            is_collect_database_specifics_statistics_enabled: self
                .is_collect_database_specifics_statistics_enabled,
            is_performance_advisor_enabled: self.is_performance_advisor_enabled,
            is_schema_advisor_enabled: self.is_schema_advisor_enabled,
            is_data_validation_enabled: self.is_data_validation_enabled,
        }
    }
}
