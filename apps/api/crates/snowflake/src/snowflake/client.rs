//! Read-only Snowflake SQL API v2 client using key-pair JWT authentication (`RS256`).
//!
//! Only executes fixed read-only metadata queries against `IS_DATABASE_ROLE_IN_SESSION(...)` and
//! `SNOWFLAKE.ACCOUNT_USAGE.{USERS, GRANTS_TO_USERS, LOGIN_HISTORY}`. Never reads customer tables
//! and never logs or retains private keys or signed JWTs beyond the in-flight request.

use std::{path::Path, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{DateTime, NaiveDateTime, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::{
    Client, StatusCode,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue},
};
use ring::rsa::KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use url::Url;

use super::model::{
    CollectionOutput, LoginEvent, PRIVILEGE_WAREHOUSE_USAGE, ROLE_GOVERNANCE_VIEWER,
    ROLE_OBJECT_VIEWER, ROLE_SECURITY_VIEWER, RoleCheckState, RoleGrant, SnowflakeUser,
    SnowflakeUserType, SourceError, VIEW_GRANTS_TO_USERS, VIEW_LOGIN_HISTORY, VIEW_USERS,
    account_locator, validate_base_url,
};
use crate::{
    http_support::{
        BACKOFF_DOUBLINGS, BodyReadError, CheckedResponseBody, MAX_PAGES, MAX_RESPONSE_BODY_BYTES,
        REQUEST_TIMEOUT, RedactedHeaderToken, backoff_delay, build_hardened_client,
        rate_limit_wait, read_response_status_first,
    },
    secret_file::{self, SecretBuffer},
};

const JWT_LIFETIME_SECS: i64 = 3600;
const ASYNC_POLL_LIMIT: usize = 32;
const MAX_STATEMENT_HANDLE_LEN: usize = 128;

const QUERY_ROLE_CHECK: &str = "SELECT \
    IS_DATABASE_ROLE_IN_SESSION('SECURITY_VIEWER') AS SECURITY_VIEWER, \
    IS_DATABASE_ROLE_IN_SESSION('GOVERNANCE_VIEWER') AS GOVERNANCE_VIEWER, \
    IS_DATABASE_ROLE_IN_SESSION('OBJECT_VIEWER') AS OBJECT_VIEWER";

const QUERY_USERS: &str = "SELECT \
    USER_ID, NAME, LOGIN_NAME, DISPLAY_NAME, EMAIL, TYPE, \
    DISABLED, DELETED_ON, HAS_MFA, EXT_AUTHN_DUO, \
    BYPASS_MFA_UNTIL, HAS_PASSWORD, LAST_SUCCESS_LOGIN \
    FROM SNOWFLAKE.ACCOUNT_USAGE.USERS";

const QUERY_GRANTS_TO_USERS: &str = "SELECT ROLE, GRANTEE_NAME, GRANTED_TO \
    FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS \
    WHERE DELETED_ON IS NULL";

const QUERY_LOGIN_HISTORY: &str = "SELECT \
    USER_NAME, MAX(EVENT_TIMESTAMP) AS EVENT_TIMESTAMP, \
    FIRST_AUTHENTICATION_FACTOR, SECOND_AUTHENTICATION_FACTOR \
    FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY \
    WHERE IS_SUCCESS = 'YES' \
    GROUP BY USER_NAME, FIRST_AUTHENTICATION_FACTOR, SECOND_AUTHENTICATION_FACTOR";

#[derive(Serialize)]
struct JwtClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    iat: i64,
    exp: i64,
}

#[derive(Serialize)]
struct StatementRequest<'a> {
    statement: &'a str,
    role: &'a str,
    warehouse: &'a str,
    database: &'a str,
    schema: &'a str,
    parameters: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatementResponse {
    #[serde(default)]
    statement_handle: Option<String>,
    #[serde(default)]
    result_set_meta_data: Option<ResultSetMetaData>,
    #[serde(default)]
    data: Option<Vec<Vec<Value>>>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResultSetMetaData {
    #[serde(default)]
    row_type: Vec<RowTypeColumn>,
    #[serde(default)]
    partition_info: Vec<PartitionInfo>,
}

#[derive(Deserialize)]
struct RowTypeColumn {
    name: String,
}

#[derive(Deserialize)]
struct PartitionInfo {
    #[serde(default)]
    #[allow(dead_code)]
    row_count: Option<u64>,
}

#[derive(Deserialize)]
struct SqlErrorBody {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default, rename = "sqlState")]
    sql_state: Option<String>,
}

/// Hardened HTTP client for Snowflake SQL API v2 (`https://.../api/v2/statements`).
#[derive(Clone, Debug)]
pub struct SnowflakeClient {
    http: Client,
    base_url: Url,
    backoff_unit: Duration,
}

impl SnowflakeClient {
    /// Builds a client for a validated Snowflake base URL (`https://` in production; loopback
    /// `http://` allowed when `allow_loopback_http` is `true` for in-process test stubs).
    pub fn new(base_url: Url, allow_loopback_http: bool) -> Result<Self, &'static str> {
        let validated = validate_base_url(base_url.as_str(), allow_loopback_http)
            .ok_or("invalid Snowflake URL")?;
        let http = build_hardened_client(!allow_loopback_http, REQUEST_TIMEOUT)
            .map_err(|_| "failed to construct HTTP client")?;
        Ok(Self {
            http,
            base_url: validated,
            backoff_unit: crate::http_support::BACKOFF_UNIT,
        })
    }

    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Reads the RSA private key PEM from `private_key_file`, computes its SubjectPublicKeyInfo
    /// SHA-256 fingerprint, signs a short-lived `KEYPAIR_JWT`, and collects role checks and
    /// `ACCOUNT_USAGE` views (`USERS`, `GRANTS_TO_USERS`, `LOGIN_HISTORY`).
    pub async fn collect(
        &self,
        account: &str,
        user: &str,
        role: &str,
        warehouse: &str,
        private_key_file: &Path,
        deadline: Instant,
    ) -> CollectionOutput {
        let token = match mint_bearer_token(account, user, private_key_file, Utc::now().timestamp())
            .await
        {
            Ok(token) => token,
            Err(err) => {
                return CollectionOutput {
                    role_check_error: Some(err),
                    users_error: Some(err),
                    grants_error: Some(err),
                    login_history_error: Some(err),
                    ..CollectionOutput::default()
                };
            }
        };
        self.collect_with_token(role, warehouse, &token, deadline)
            .await
    }

    pub(crate) async fn collect_with_token(
        &self,
        role: &str,
        warehouse: &str,
        token: &RedactedHeaderToken,
        deadline: Instant,
    ) -> CollectionOutput {
        let mut out = CollectionOutput::default();

        // 1. Check narrowest read-only database roles held in session.
        out.statements_executed.insert(QUERY_ROLE_CHECK.to_owned());
        match self
            .execute_sql(QUERY_ROLE_CHECK, role, warehouse, token, deadline)
            .await
        {
            Ok(table) => {
                out.role_check = parse_role_check(&table);
                out.missing_roles = out.role_check.missing_roles();
                if out.role_check.missing_any_required() {
                    out.role_check_error = Some(SourceError::MissingPermission);
                }
            }
            Err(err) => {
                if err == SourceError::MissingPermission {
                    out.missing_roles.push(PRIVILEGE_WAREHOUSE_USAGE.to_owned());
                }
                out.role_check_error = Some(err);
                if err == SourceError::Authentication {
                    out.users_error = Some(SourceError::Authentication);
                    out.grants_error = Some(SourceError::Authentication);
                    out.login_history_error = Some(SourceError::Authentication);
                    return out;
                }
            }
        }

        // 2. Read ACCOUNT_USAGE.USERS.
        out.statements_executed.insert(QUERY_USERS.to_owned());
        match self
            .execute_sql(QUERY_USERS, role, warehouse, token, deadline)
            .await
        {
            Ok(table) => match parse_users(&table) {
                Ok(users) => out.users = users,
                Err(()) => {
                    out.users_error = Some(SourceError::SourceUnavailable);
                    out.unreadable_views.push(VIEW_USERS.to_owned());
                }
            },
            Err(err) => {
                out.users_error = Some(err);
                record_view_error(err, VIEW_USERS, &mut out);
                if err == SourceError::Authentication {
                    out.grants_error = Some(SourceError::Authentication);
                    out.login_history_error = Some(SourceError::Authentication);
                    return out;
                }
            }
        }

        // 3. Read ACCOUNT_USAGE.GRANTS_TO_USERS.
        out.statements_executed
            .insert(QUERY_GRANTS_TO_USERS.to_owned());
        match self
            .execute_sql(QUERY_GRANTS_TO_USERS, role, warehouse, token, deadline)
            .await
        {
            Ok(table) => match parse_grants(&table) {
                Ok(grants) => out.grants = grants,
                Err(()) => {
                    out.grants_error = Some(SourceError::SourceUnavailable);
                    out.unreadable_views.push(VIEW_GRANTS_TO_USERS.to_owned());
                }
            },
            Err(err) => {
                out.grants_error = Some(err);
                record_view_error(err, VIEW_GRANTS_TO_USERS, &mut out);
                if err == SourceError::Authentication {
                    out.login_history_error = Some(SourceError::Authentication);
                    return out;
                }
            }
        }

        // 4. Read ACCOUNT_USAGE.LOGIN_HISTORY (grouped successful authentication factors).
        out.statements_executed
            .insert(QUERY_LOGIN_HISTORY.to_owned());
        match self
            .execute_sql(QUERY_LOGIN_HISTORY, role, warehouse, token, deadline)
            .await
        {
            Ok(table) => match parse_login_history(&table) {
                Ok(events) => out.login_history = events,
                Err(()) => {
                    out.login_history_error = Some(SourceError::SourceUnavailable);
                    out.unreadable_views.push(VIEW_LOGIN_HISTORY.to_owned());
                }
            },
            Err(err) => {
                out.login_history_error = Some(err);
                record_view_error(err, VIEW_LOGIN_HISTORY, &mut out);
            }
        }

        if out.role_check.security_viewer == Some(false)
            && !out.missing_roles.iter().any(|r| r == ROLE_SECURITY_VIEWER)
        {
            out.missing_roles.push(ROLE_SECURITY_VIEWER.to_owned());
        }
        if out.role_check.governance_viewer == Some(false)
            && !out
                .missing_roles
                .iter()
                .any(|r| r == ROLE_GOVERNANCE_VIEWER)
        {
            out.missing_roles.push(ROLE_GOVERNANCE_VIEWER.to_owned());
        }
        if out.role_check.object_viewer == Some(false)
            && !out.missing_roles.iter().any(|r| r == ROLE_OBJECT_VIEWER)
        {
            out.missing_roles.push(ROLE_OBJECT_VIEWER.to_owned());
        }

        out
    }

    async fn execute_sql(
        &self,
        statement: &str,
        role: &str,
        warehouse: &str,
        token: &RedactedHeaderToken,
        deadline: Instant,
    ) -> Result<ResultTable, SourceError> {
        let submit_url = self
            .base_url
            .join("/api/v2/statements")
            .map_err(|_| SourceError::SourceUnavailable)?;
        let body = StatementRequest {
            statement,
            role,
            warehouse,
            database: "SNOWFLAKE",
            schema: "ACCOUNT_USAGE",
            parameters: json!({
                "TIMESTAMP_OUTPUT_FORMAT": "YYYY-MM-DD\"T\"HH24:MI:SS.FF3TZH:TZM",
                "TIMESTAMP_LTZ_OUTPUT_FORMAT": "YYYY-MM-DD\"T\"HH24:MI:SS.FF3TZH:TZM",
                "TIMEZONE": "UTC"
            }),
        };
        let payload = serde_json::to_vec(&body).map_err(|_| SourceError::SourceUnavailable)?;

        let mut response = self
            .send_with_retry(
                || {
                    let mut req = self.http.post(submit_url.clone()).body(payload.clone());
                    req = apply_auth_headers(req, token, true)?;
                    Ok(req)
                },
                deadline,
            )
            .await?;

        // Handle 202 Accepted async execution handle polling.
        if response.status == StatusCode::ACCEPTED {
            let handle = response
                .parsed
                .as_ref()
                .and_then(|r| r.statement_handle.as_deref())
                .ok_or(SourceError::SourceUnavailable)?
                .to_owned();
            response = self.poll_statement(&handle, token, deadline).await?;
        }

        let parsed = response.parsed.ok_or(SourceError::SourceUnavailable)?;
        let meta = parsed
            .result_set_meta_data
            .ok_or(SourceError::SourceUnavailable)?;
        let columns: Vec<String> = meta
            .row_type
            .into_iter()
            .map(|c| c.name.to_ascii_uppercase())
            .collect();
        if columns.is_empty() {
            return Err(SourceError::SourceUnavailable);
        }

        let partition_count = meta.partition_info.len().max(1);
        if partition_count > MAX_PAGES {
            return Err(SourceError::PageLimit);
        }

        let mut rows = parsed.data.unwrap_or_default();
        if partition_count > 1 {
            let handle = parsed
                .statement_handle
                .as_deref()
                .ok_or(SourceError::SourceUnavailable)?;
            let base_part_url = self.statement_url(handle)?;
            for partition in 1..partition_count {
                let mut part_url = base_part_url.clone();
                part_url
                    .query_pairs_mut()
                    .append_pair("partition", &partition.to_string());
                let part_res = self
                    .send_with_retry(
                        || {
                            let req = self.http.get(part_url.clone());
                            apply_auth_headers(req, token, false)
                        },
                        deadline,
                    )
                    .await?;
                if part_res.status != StatusCode::OK {
                    return Err(SourceError::SourceUnavailable);
                }
                let part_data = part_res
                    .parsed
                    .and_then(|p| p.data)
                    .ok_or(SourceError::SourceUnavailable)?;
                rows.extend(part_data);
            }
        }

        Ok(ResultTable { columns, rows })
    }

    fn statement_url(&self, handle: &str) -> Result<Url, SourceError> {
        if !is_valid_statement_handle(handle) {
            return Err(SourceError::SourceUnavailable);
        }
        self.base_url
            .join(&format!("/api/v2/statements/{handle}"))
            .map_err(|_| SourceError::SourceUnavailable)
    }

    async fn poll_statement(
        &self,
        handle: &str,
        token: &RedactedHeaderToken,
        deadline: Instant,
    ) -> Result<StatementOutcome, SourceError> {
        let poll_url = self.statement_url(handle)?;
        for attempt in 0..ASYNC_POLL_LIMIT {
            let delay = backoff_delay(self.backoff_unit, attempt.min(4) as u32);
            let now = Instant::now();
            if now + delay >= deadline {
                return Err(SourceError::SourceUnavailable);
            }
            tokio::time::sleep(delay).await;
            let outcome = self
                .send_with_retry(
                    || {
                        let req = self.http.get(poll_url.clone());
                        apply_auth_headers(req, token, false)
                    },
                    deadline,
                )
                .await?;
            if outcome.status != StatusCode::ACCEPTED {
                return Ok(outcome);
            }
        }
        Err(SourceError::SourceUnavailable)
    }

    async fn send_with_retry(
        &self,
        build: impl Fn() -> Result<reqwest::RequestBuilder, SourceError>,
        deadline: Instant,
    ) -> Result<StatementOutcome, SourceError> {
        let mut rate_attempt = 0u32;
        let mut transient_attempt = 0u32;
        loop {
            if Instant::now() >= deadline {
                return Err(SourceError::SourceUnavailable);
            }
            let req = build()?;
            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(_) => {
                    if transient_attempt >= BACKOFF_DOUBLINGS {
                        return Err(SourceError::SourceUnavailable);
                    }
                    let wait = backoff_delay(self.backoff_unit, transient_attempt);
                    transient_attempt += 1;
                    if Instant::now() + wait >= deadline {
                        return Err(SourceError::SourceUnavailable);
                    }
                    tokio::time::sleep(wait).await;
                    continue;
                }
            };
            let status = resp.status();
            let headers = resp.headers().clone();

            if status == StatusCode::TOO_MANY_REQUESTS {
                if rate_attempt >= BACKOFF_DOUBLINGS {
                    return Err(SourceError::RateLimit);
                }
                let wait = rate_limit_wait(&headers, Utc::now())
                    .unwrap_or_else(|| backoff_delay(self.backoff_unit, rate_attempt));
                if Instant::now() + wait >= deadline {
                    return Err(SourceError::RateLimit);
                }
                rate_attempt += 1;
                tokio::time::sleep(wait).await;
                continue;
            }

            if status == StatusCode::UNAUTHORIZED {
                return Err(SourceError::Authentication);
            }
            if status == StatusCode::FORBIDDEN {
                return Err(SourceError::MissingPermission);
            }
            if status.is_server_error() {
                if transient_attempt >= BACKOFF_DOUBLINGS {
                    return Err(SourceError::SourceUnavailable);
                }
                let wait = backoff_delay(self.backoff_unit, transient_attempt);
                transient_attempt += 1;
                if Instant::now() + wait >= deadline {
                    return Err(SourceError::SourceUnavailable);
                }
                tokio::time::sleep(wait).await;
                continue;
            }

            let checked = read_response_status_first(
                resp,
                Some(deadline),
                Some(MAX_RESPONSE_BODY_BYTES),
                |st| st == StatusCode::UNPROCESSABLE_ENTITY || st == StatusCode::BAD_REQUEST,
            )
            .await
            .map_err(|err| match err {
                BodyReadError::TooLarge => SourceError::ResponseTooLarge,
                BodyReadError::TimedOut | BodyReadError::Transport => {
                    SourceError::SourceUnavailable
                }
            })?;

            let bytes = match checked {
                CheckedResponseBody::Success(bytes) => bytes,
                CheckedResponseBody::Error {
                    status: StatusCode::UNPROCESSABLE_ENTITY | StatusCode::BAD_REQUEST,
                    body,
                } => {
                    return Err(body
                        .as_deref()
                        .map_or(SourceError::SourceUnavailable, classify_sql_error));
                }
                CheckedResponseBody::Error { .. } => {
                    return Err(SourceError::SourceUnavailable);
                }
            };

            if status != StatusCode::OK && status != StatusCode::ACCEPTED {
                return Err(SourceError::SourceUnavailable);
            }

            let parsed: StatementResponse =
                serde_json::from_slice(&bytes).map_err(|_| SourceError::SourceUnavailable)?;
            if status == StatusCode::OK
                && parsed.result_set_meta_data.is_none()
                && parsed.data.is_none()
                && (parsed.code.is_some() || parsed.message.is_some())
            {
                return Err(classify_sql_error(&bytes));
            }

            return Ok(StatementOutcome {
                status,
                parsed: Some(parsed),
            });
        }
    }
}

struct StatementOutcome {
    status: StatusCode,
    parsed: Option<StatementResponse>,
}

struct ResultTable {
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
}

impl ResultTable {
    fn col(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|col| col == name)
    }
}

fn apply_auth_headers(
    mut req: reqwest::RequestBuilder,
    token: &RedactedHeaderToken,
    has_body: bool,
) -> Result<reqwest::RequestBuilder, SourceError> {
    let mut headers = HeaderMap::new();
    let auth_val = token.header_value().ok_or(SourceError::Authentication)?;
    headers.insert(AUTHORIZATION, auth_val);
    headers.insert(
        "X-Snowflake-Authorization-Token-Type",
        HeaderValue::from_static("KEYPAIR_JWT"),
    );
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    if has_body {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    req = req.headers(headers);
    Ok(req)
}

fn record_view_error(err: SourceError, view: &str, out: &mut CollectionOutput) {
    match err {
        SourceError::OutOfLicence => out.plan_limited_views.push(view.to_owned()),
        SourceError::MissingPermission
        | SourceError::SourceUnavailable
        | SourceError::ResponseTooLarge
        | SourceError::PageLimit => {
            out.unreadable_views.push(view.to_owned());
        }
        SourceError::Authentication | SourceError::RateLimit => {}
    }
}

fn classify_sql_error(body: &[u8]) -> SourceError {
    let Ok(err) = serde_json::from_slice::<SqlErrorBody>(body) else {
        return SourceError::SourceUnavailable;
    };
    let msg = err.message.unwrap_or_default().to_ascii_lowercase();
    let code = err.code.unwrap_or_default();
    let state = err.sql_state.unwrap_or_default();

    if msg.contains("jwt")
        || msg.contains("authentication")
        || msg.contains("key pair")
        || msg.contains("invalid token")
        || code == "390144"
    {
        return SourceError::Authentication;
    }
    if msg.contains("edition")
        || msg.contains("plan")
        || msg.contains("enterprise")
        || msg.contains("business critical")
        || msg.contains("unsupported feature")
        || msg.contains("not enabled for your account")
    {
        return SourceError::OutOfLicence;
    }
    if msg.contains("insufficient privileges")
        || msg.contains("sql access control error")
        || msg.contains("no active warehouse")
        || msg.contains("not authorized")
        || msg.contains("permission")
        || msg.contains("usage privilege")
        || state == "42501"
    {
        return SourceError::MissingPermission;
    }
    SourceError::SourceUnavailable
}

/// Validates and signs a Snowflake `KEYPAIR_JWT` from an RSA private key PEM file (`PKCS#8` or
/// `PKCS#1`), returning a redacted, zeroized bearer token header value.
pub(crate) async fn mint_bearer_token(
    account: &str,
    user: &str,
    private_key_file: &Path,
    now_unix: i64,
) -> Result<RedactedHeaderToken, SourceError> {
    let secret = secret_file::read(private_key_file)
        .await
        .map_err(|_| SourceError::Authentication)?;
    mint_bearer_token_from_buffer(account, user, &secret, now_unix)
}

pub(crate) fn mint_bearer_token_from_buffer(
    account: &str,
    user: &str,
    secret: &SecretBuffer,
    now_unix: i64,
) -> Result<RedactedHeaderToken, SourceError> {
    let spki_fp = rsa_spki_fingerprint_b64(secret.as_str()).ok_or(SourceError::Authentication)?;
    let encoding_key =
        EncodingKey::from_rsa_pem(secret.as_bytes()).map_err(|_| SourceError::Authentication)?;

    let qualified_user = format!(
        "{}.{}",
        account_locator(account),
        user.trim().to_ascii_uppercase()
    );
    let issuer = format!("{qualified_user}.SHA256:{spki_fp}");
    let claims = JwtClaims {
        iss: &issuer,
        sub: &qualified_user,
        iat: now_unix,
        exp: now_unix + JWT_LIFETIME_SECS,
    };
    let mut jwt = encode(&Header::new(Algorithm::RS256), &claims, &encoding_key)
        .map_err(|_| SourceError::Authentication)?;
    let token = RedactedHeaderToken::with_scheme("Bearer", &jwt);
    open_compliance_core::secret_wipe::wipe_string(&mut jwt);
    token.ok_or(SourceError::Authentication)
}

/// Validates that a PEM string holds a readable PKCS#8 or PKCS#1 RSA private key.
pub fn key_pem_valid(pem: &str) -> bool {
    rsa_spki_fingerprint_b64(pem).is_some()
        && EncodingKey::from_rsa_pem(pem.trim().as_bytes()).is_ok()
}

/// Computes the base64-encoded SHA-256 digest of the RSA SubjectPublicKeyInfo (`SPKI`) DER from a
/// PEM-encoded RSA private key (`PKCS#8` or `PKCS#1`).
pub(crate) fn rsa_spki_fingerprint_b64(pem: &str) -> Option<String> {
    let (is_pkcs8, mut der) = decode_rsa_pem(pem)?;
    let keypair = if is_pkcs8 {
        KeyPair::from_pkcs8(&der).ok()
    } else {
        KeyPair::from_der(&der).ok()
    };
    open_compliance_core::secret_wipe::wipe_bytes(&mut der);
    let keypair = keypair?;
    let spki = wrap_pkcs1_pub_as_spki(keypair.public().as_ref());
    let digest = Sha256::digest(&spki);
    Some(BASE64_STANDARD.encode(digest))
}

fn decode_rsa_pem(pem: &str) -> Option<(bool, Vec<u8>)> {
    let trimmed = pem.trim();
    let (begin, end, is_pkcs8) = if trimmed.contains("-----BEGIN PRIVATE KEY-----") {
        (
            "-----BEGIN PRIVATE KEY-----",
            "-----END PRIVATE KEY-----",
            true,
        )
    } else if trimmed.contains("-----BEGIN RSA PRIVATE KEY-----") {
        (
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
            false,
        )
    } else {
        return None;
    };
    let start = trimmed.find(begin)? + begin.len();
    let stop = trimmed[start..].find(end)? + start;
    let mut b64: String = trimmed[start..stop]
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    let decoded = BASE64_STANDARD.decode(&b64).ok();
    open_compliance_core::secret_wipe::wipe_string(&mut b64);
    let der = decoded?;
    Some((is_pkcs8, der))
}

/// Wraps a PKCS#1 `RSAPublicKey` DER slice into an ASN.1 `SubjectPublicKeyInfo` DER vector:
/// `SEQUENCE { SEQUENCE { OID rsaEncryption, NULL }, BIT STRING (0 unused bits || pkcs1) }`.
pub(crate) fn wrap_pkcs1_pub_as_spki(pkcs1_pub: &[u8]) -> Vec<u8> {
    // SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL }
    const RSA_ALG_ID: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut bit_string = Vec::with_capacity(1 + 4 + 1 + pkcs1_pub.len());
    bit_string.push(0x03); // BIT STRING tag
    push_der_len(&mut bit_string, 1 + pkcs1_pub.len());
    bit_string.push(0x00); // 0 unused bits
    bit_string.extend_from_slice(pkcs1_pub);

    let total_inner = RSA_ALG_ID.len() + bit_string.len();
    let mut spki = Vec::with_capacity(1 + 4 + total_inner);
    spki.push(0x30); // SEQUENCE tag
    push_der_len(&mut spki, total_inner);
    spki.extend_from_slice(&RSA_ALG_ID);
    spki.extend_from_slice(&bit_string);
    spki
}

fn push_der_len(buf: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        buf.push(len as u8);
    } else if len <= 0xff {
        buf.push(0x81);
        buf.push(len as u8);
    } else if len <= 0xffff {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push(len as u8);
    } else {
        buf.push(0x83);
        buf.push((len >> 16) as u8);
        buf.push((len >> 8) as u8);
        buf.push(len as u8);
    }
}

fn cell<'a>(table: &ResultTable, row: &'a [Value], name: &str) -> Option<&'a Value> {
    let idx = table.col(name)?;
    row.get(idx)
}

fn cell_str(val: Option<&Value>) -> Option<String> {
    match val {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        Some(Value::Bool(b)) => Some(if *b { "true" } else { "false" }.to_owned()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(_) => None,
    }
}

fn cell_bool(val: Option<&Value>) -> Option<bool> {
    match val {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::Number(n)) => n.as_i64().map(|v| v != 0),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "t" | "y" => Some(true),
            "false" | "0" | "no" | "f" | "n" => Some(false),
            _ => None,
        },
        Some(_) => None,
    }
}

fn is_valid_statement_handle(handle: &str) -> bool {
    !handle.is_empty()
        && handle.len() <= MAX_STATEMENT_HANDLE_LEN
        && handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_bool_cell(val: Option<&Value>, null_default: bool) -> Result<bool, ()> {
    match val {
        None | Some(Value::Null) => Ok(null_default),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(null_default),
        other => cell_bool(other).ok_or(()),
    }
}

fn optional_cell_timestamp(val: Option<&Value>) -> Result<Option<DateTime<Utc>>, ()> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        other => cell_timestamp(other).map(Some).ok_or(()),
    }
}

fn parse_epoch_timestamp(ts: &str) -> Option<DateTime<Utc>> {
    if let Some((secs_str, frac_str)) = ts.split_once('.') {
        if frac_str.is_empty() || !frac_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let secs = secs_str.parse::<i64>().ok()?;
        let mut padded = frac_str.chars().take(9).collect::<String>();
        while padded.len() < 9 {
            padded.push('0');
        }
        let nanos = padded.parse::<u32>().ok()?;
        return DateTime::from_timestamp(secs, nanos);
    }
    if let Ok(val) = ts.parse::<i128>() {
        if val.abs() >= 1_000_000_000_000_000 {
            let secs = i64::try_from(val.div_euclid(1_000_000_000)).ok()?;
            let nanos = u32::try_from(val.rem_euclid(1_000_000_000)).ok()?;
            return DateTime::from_timestamp(secs, nanos);
        }
        if val.abs() <= 253_402_300_799 {
            let secs = i64::try_from(val).ok()?;
            return DateTime::from_timestamp(secs, 0);
        }
    }
    None
}

fn cell_timestamp(val: Option<&Value>) -> Option<DateTime<Utc>> {
    let raw = cell_str(val)?;
    if let Ok(dt) = DateTime::parse_from_rfc3339(&raw) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%.f %z",
        "%Y-%m-%d %H:%M:%S %z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(&raw, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&raw, fmt) {
            return Some(naive.and_utc());
        }
    }
    // Snowflake SQL API default epoch numeric strings:
    // - TIMESTAMP_LTZ / TIMESTAMP_NTZ: "<secs>.<frac>" or integer epoch seconds / nanoseconds
    // - TIMESTAMP_TZ: "<secs>.<frac> <offset>" where timezone_minutes = offset - 1440 (0..=2880)
    let ts_part = if let Some((ts, tz)) = raw.split_once(' ') {
        let tz_offset: i32 = tz.parse().ok()?;
        if !(0..=2880).contains(&tz_offset) {
            return None;
        }
        ts
    } else {
        raw.as_str()
    };
    parse_epoch_timestamp(ts_part)
}

fn parse_role_check(table: &ResultTable) -> RoleCheckState {
    let Some(row) = table.rows.first() else {
        return RoleCheckState::default();
    };
    RoleCheckState {
        security_viewer: cell_bool(cell(table, row, "SECURITY_VIEWER")),
        governance_viewer: cell_bool(cell(table, row, "GOVERNANCE_VIEWER")),
        object_viewer: cell_bool(cell(table, row, "OBJECT_VIEWER")),
    }
}

fn parse_users(table: &ResultTable) -> Result<Vec<SnowflakeUser>, ()> {
    if table.col("NAME").is_none()
        || table.col("HAS_MFA").is_none()
        || table.col("DISABLED").is_none()
        || table.col("HAS_PASSWORD").is_none()
    {
        return Err(());
    }
    let mut users = Vec::with_capacity(table.rows.len());
    for row in &table.rows {
        let Some(name) = cell_str(cell(table, row, "NAME")) else {
            return Err(());
        };
        let user_id = cell_str(cell(table, row, "USER_ID")).unwrap_or_else(|| name.clone());
        let login_name = cell_str(cell(table, row, "LOGIN_NAME")).unwrap_or_else(|| name.clone());
        let display_name = cell_str(cell(table, row, "DISPLAY_NAME"));
        let email = cell_str(cell(table, row, "EMAIL"));
        let user_type = SnowflakeUserType::parse(cell_str(cell(table, row, "TYPE")).as_deref());
        let disabled = parse_bool_cell(cell(table, row, "DISABLED"), false)?;
        let deleted_on = optional_cell_timestamp(cell(table, row, "DELETED_ON"))?;
        let has_mfa = parse_bool_cell(cell(table, row, "HAS_MFA"), false)?;
        let ext_authn_duo = parse_bool_cell(cell(table, row, "EXT_AUTHN_DUO"), false)?;
        let bypass_mfa_until = optional_cell_timestamp(cell(table, row, "BYPASS_MFA_UNTIL"))?;
        let has_password = parse_bool_cell(cell(table, row, "HAS_PASSWORD"), true)?;
        let last_success_login = optional_cell_timestamp(cell(table, row, "LAST_SUCCESS_LOGIN"))?;
        users.push(SnowflakeUser {
            user_id,
            name,
            login_name,
            display_name,
            email,
            user_type,
            disabled,
            deleted_on,
            has_mfa,
            ext_authn_duo,
            bypass_mfa_until,
            has_password,
            last_success_login,
        });
    }
    Ok(users)
}

fn parse_grants(table: &ResultTable) -> Result<Vec<RoleGrant>, ()> {
    if table.col("ROLE").is_none() || table.col("GRANTEE_NAME").is_none() {
        return Err(());
    }
    let mut grants = Vec::with_capacity(table.rows.len());
    for row in &table.rows {
        let Some(role) = cell_str(cell(table, row, "ROLE")) else {
            return Err(());
        };
        let Some(grantee_name) = cell_str(cell(table, row, "GRANTEE_NAME")) else {
            return Err(());
        };
        let granted_to =
            cell_str(cell(table, row, "GRANTED_TO")).unwrap_or_else(|| "USER".to_owned());
        grants.push(RoleGrant {
            role,
            grantee_name,
            granted_to,
        });
    }
    Ok(grants)
}

fn parse_login_history(table: &ResultTable) -> Result<Vec<LoginEvent>, ()> {
    if table.col("USER_NAME").is_none() || table.col("EVENT_TIMESTAMP").is_none() {
        return Err(());
    }
    let mut events = Vec::with_capacity(table.rows.len());
    for row in &table.rows {
        let Some(user_name) = cell_str(cell(table, row, "USER_NAME")) else {
            return Err(());
        };
        let Some(event_timestamp) = cell_timestamp(cell(table, row, "EVENT_TIMESTAMP")) else {
            return Err(());
        };
        let first_authentication_factor = cell_str(cell(table, row, "FIRST_AUTHENTICATION_FACTOR"));
        let second_authentication_factor =
            cell_str(cell(table, row, "SECOND_AUTHENTICATION_FACTOR"));
        events.push(LoginEvent {
            user_name,
            event_timestamp,
            first_authentication_factor,
            second_authentication_factor,
        });
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use std::{
        process::Command,
        sync::{
            Arc, OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use axum::{
        Json, Router,
        extract::Query,
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use jsonwebtoken::{DecodingKey, Validation, decode};
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use super::*;

    struct TestRsaKeyPair {
        pkcs8_pem: String,
        pkcs1_pem: String,
        public_spki_der: Vec<u8>,
        public_pem: String,
    }

    fn test_rsa_keypair() -> &'static TestRsaKeyPair {
        static PAIR: OnceLock<TestRsaKeyPair> = OnceLock::new();
        PAIR.get_or_init(|| {
            let pkcs8 = Command::new("openssl")
                .args([
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    "rsa_keygen_bits:2048",
                ])
                .output()
                .expect("openssl genpkey");
            assert!(pkcs8.status.success());

            let run_pipe = |args: &[&str], input: &[u8]| -> Vec<u8> {
                use std::io::Write;
                let mut child = Command::new("openssl")
                    .args(args)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                child.stdin.take().unwrap().write_all(input).unwrap();
                let out = child.wait_with_output().unwrap();
                assert!(out.status.success());
                out.stdout
            };

            let pkcs1 = run_pipe(&["rsa", "-traditional"], &pkcs8.stdout);
            let public_pem = run_pipe(&["pkey", "-pubout"], &pkcs8.stdout);
            let public_spki_der = run_pipe(&["pkey", "-pubout", "-outform", "DER"], &pkcs8.stdout);

            TestRsaKeyPair {
                pkcs8_pem: String::from_utf8(pkcs8.stdout).unwrap(),
                pkcs1_pem: String::from_utf8(pkcs1).unwrap(),
                public_spki_der,
                public_pem: String::from_utf8(public_pem).unwrap(),
            }
        })
    }

    #[tokio::test]
    async fn keypair_jwt_supports_pkcs8_and_pkcs1_and_matches_openssl_spki_fingerprint() {
        let pair = test_rsa_keypair();
        let dir = tempfile::tempdir().unwrap();

        let expected_fp = BASE64_STANDARD.encode(Sha256::digest(&pair.public_spki_der));
        assert_eq!(
            rsa_spki_fingerprint_b64(&pair.pkcs8_pem).as_deref(),
            Some(expected_fp.as_str())
        );
        assert_eq!(
            rsa_spki_fingerprint_b64(&pair.pkcs1_pem).as_deref(),
            Some(expected_fp.as_str())
        );

        let key_path = dir.path().join("rsa_key.p8");
        std::fs::write(&key_path, &pair.pkcs1_pem).unwrap();

        let token = mint_bearer_token(
            "xy12345.us-east-1",
            "open_compliance",
            &key_path,
            1_700_000_000,
        )
        .await
        .expect("token");
        let debug_text = format!("{token:?}");
        assert_eq!(debug_text, "RedactedHeaderToken(..)");
        assert!(!debug_text.contains("Bearer"));

        let hdr = token.header_value().unwrap();
        let raw_jwt = hdr.to_str().unwrap().strip_prefix("Bearer ").unwrap();

        #[derive(Deserialize)]
        struct Claims {
            iss: String,
            sub: String,
            iat: i64,
            exp: i64,
        }
        let mut val = Validation::new(Algorithm::RS256);
        val.validate_exp = false;
        let decoded = decode::<Claims>(
            raw_jwt,
            &DecodingKey::from_rsa_pem(pair.public_pem.as_bytes()).unwrap(),
            &val,
        )
        .unwrap();
        assert_eq!(
            decoded.claims.iss,
            format!("XY12345.OPEN_COMPLIANCE.SHA256:{expected_fp}")
        );
        assert_eq!(decoded.claims.sub, "XY12345.OPEN_COMPLIANCE");
        assert_eq!(decoded.claims.iat, 1_700_000_000);
        assert_eq!(decoded.claims.exp, 1_700_003_600);
    }

    #[tokio::test]
    async fn collects_paginated_views_and_async_statements_without_customer_table_queries() {
        let pair = test_rsa_keypair();
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.p8");
        std::fs::write(&key_path, &pair.pkcs8_pem).unwrap();

        let poll_count = Arc::new(AtomicUsize::new(0));
        let poll_ref = poll_count.clone();
        let seen_statements = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let seen_ref = seen_statements.clone();
        let pub_pem = pair.public_pem.clone();

        #[derive(Deserialize)]
        struct Body {
            statement: String,
        }
        #[derive(Deserialize)]
        struct PartQuery {
            partition: Option<usize>,
        }

        let app = Router::new()
            .route(
                "/api/v2/statements",
                post(move |headers: HeaderMap, Json(body): Json<Body>| {
                    let pub_pem = pub_pem.clone();
                    let seen_ref = seen_ref.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let jwt = auth.strip_prefix("Bearer ").expect("Bearer JWT");
                        let mut val = Validation::new(Algorithm::RS256);
                        val.validate_exp = false;
                        decode::<Value>(
                            jwt,
                            &DecodingKey::from_rsa_pem(pub_pem.as_bytes()).unwrap(),
                            &val,
                        )
                        .expect("valid RS256 signature");
                        assert_eq!(
                            headers
                                .get("x-snowflake-authorization-token-type")
                                .and_then(|v| v.to_str().ok()),
                            Some("KEYPAIR_JWT")
                        );
                        seen_ref.lock().await.push(body.statement.clone());

                        if body.statement.contains("IS_DATABASE_ROLE_IN_SESSION") {
                            return (
                                StatusCode::ACCEPTED,
                                Json(json!({ "statementHandle": "handle-roles" })),
                            );
                        }
                        if body.statement.contains("ACCOUNT_USAGE.USERS") {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "statementHandle": "handle-users",
                                    "resultSetMetaData": {
                                        "rowType": [
                                            {"name": "USER_ID"},
                                            {"name": "NAME"},
                                            {"name": "LOGIN_NAME"},
                                            {"name": "DISPLAY_NAME"},
                                            {"name": "EMAIL"},
                                            {"name": "TYPE"},
                                            {"name": "DISABLED"},
                                            {"name": "DELETED_ON"},
                                            {"name": "HAS_MFA"},
                                            {"name": "EXT_AUTHN_DUO"},
                                            {"name": "BYPASS_MFA_UNTIL"},
                                            {"name": "HAS_PASSWORD"},
                                            {"name": "LAST_SUCCESS_LOGIN"}
                                        ],
                                        "partitionInfo": [{"rowCount": 1}, {"rowCount": 1}]
                                    },
                                    "data": [[
                                        "101", "ALICE", "ALICE@EXAMPLE.COM", "Alice",
                                        "alice@example.com", "PERSON", "false", null,
                                        "true", "false", null, "true", "2026-12-10T09:00:00.000Z"
                                    ]]
                                })),
                            );
                        }
                        if body.statement.contains("ACCOUNT_USAGE.GRANTS_TO_USERS") {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "resultSetMetaData": {
                                        "rowType": [
                                            {"name": "ROLE"},
                                            {"name": "GRANTEE_NAME"},
                                            {"name": "GRANTED_TO"}
                                        ],
                                        "partitionInfo": [{"rowCount": 1}]
                                    },
                                    "data": [["ACCOUNTADMIN", "ALICE", "USER"]]
                                })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "resultSetMetaData": {
                                    "rowType": [
                                        {"name": "USER_NAME"},
                                        {"name": "EVENT_TIMESTAMP"},
                                        {"name": "FIRST_AUTHENTICATION_FACTOR"},
                                        {"name": "SECOND_AUTHENTICATION_FACTOR"}
                                    ],
                                    "partitionInfo": [{"rowCount": 1}]
                                },
                                "data": [["ALICE", "1765357200.000000000", "PASSWORD", "TOTP"]]
                            })),
                        )
                    }
                }),
            )
            .route(
                "/api/v2/statements/{handle}",
                get(
                    move |axum::extract::Path(handle): axum::extract::Path<String>,
                          Query(q): Query<PartQuery>| {
                        let poll_ref = poll_ref.clone();
                        async move {
                            if handle == "handle-roles" {
                                let n = poll_ref.fetch_add(1, Ordering::SeqCst);
                                if n == 0 {
                                    return (
                                        StatusCode::ACCEPTED,
                                        Json(json!({ "statementHandle": "handle-roles" })),
                                    );
                                }
                                return (
                                    StatusCode::OK,
                                    Json(json!({
                                        "resultSetMetaData": {
                                            "rowType": [
                                                {"name": "SECURITY_VIEWER"},
                                                {"name": "GOVERNANCE_VIEWER"},
                                                {"name": "OBJECT_VIEWER"}
                                            ],
                                            "partitionInfo": [{"rowCount": 1}]
                                        },
                                        "data": [["true", "true", "true"]]
                                    })),
                                );
                            }
                            assert_eq!(handle, "handle-users");
                            assert_eq!(q.partition, Some(1));
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "data": [[
                                        "102", "SVC_BI", "SVC_BI", "BI Service",
                                        null, "SERVICE", "false", null,
                                        "false", "false", null, "false", "2026-12-10T10:00:00.000Z"
                                    ]]
                                })),
                            )
                        }
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = SnowflakeClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true)
            .unwrap()
            .with_backoff_unit(Duration::from_millis(1));
        let deadline = Instant::now() + Duration::from_secs(5);
        let out = client
            .collect(
                "ACME-PROD",
                "OPEN_COMPLIANCE",
                "OPEN_COMPLIANCE_READER",
                "COMPLIANCE_WH",
                &key_path,
                deadline,
            )
            .await;

        assert!(out.role_check.has_all_required());
        assert_eq!(out.users.len(), 2);
        assert_eq!(out.users[0].name, "ALICE");
        assert!(out.users[0].has_mfa);
        assert_eq!(out.users[1].name, "SVC_BI");
        assert!(out.users[1].user_type.is_service());
        assert_eq!(out.grants.len(), 1);
        assert_eq!(out.grants[0].role, "ACCOUNTADMIN");
        assert_eq!(out.login_history.len(), 1);
        assert_eq!(out.login_history[0].user_name, "ALICE");
        assert!(poll_count.load(Ordering::SeqCst) >= 2);

        let executed = seen_statements.lock().await;
        assert_eq!(executed.len(), 4);
        assert!(executed.iter().all(|sql| {
            sql.contains("IS_DATABASE_ROLE_IN_SESSION") || sql.contains("SNOWFLAKE.ACCOUNT_USAGE.")
        }));
    }

    #[tokio::test]
    async fn classifies_missing_privilege_unreadable_view_and_plan_errors() {
        let pair = test_rsa_keypair();
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.p8");
        std::fs::write(&key_path, &pair.pkcs8_pem).unwrap();

        #[derive(Deserialize)]
        struct Body {
            statement: String,
        }

        let app = Router::new().route(
            "/api/v2/statements",
            post(move |Json(body): Json<Body>| async move {
                if body.statement.contains("IS_DATABASE_ROLE_IN_SESSION") {
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "resultSetMetaData": {
                                "rowType": [
                                    {"name": "SECURITY_VIEWER"},
                                    {"name": "GOVERNANCE_VIEWER"},
                                    {"name": "OBJECT_VIEWER"}
                                ],
                                "partitionInfo": [{"rowCount": 1}]
                            },
                            "data": [["true", "false", "true"]]
                        })),
                    );
                }
                if body.statement.contains("ACCOUNT_USAGE.USERS") {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({
                            "code": "090001",
                            "sqlState": "42501",
                            "message": "SQL compilation error: Object 'SNOWFLAKE.ACCOUNT_USAGE.USERS' does not exist or not authorized (insufficient privileges)"
                        })),
                    );
                }
                if body.statement.contains("ACCOUNT_USAGE.GRANTS_TO_USERS") {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({
                            "code": "002003",
                            "message": "Feature not enabled for your account edition / plan"
                        })),
                    );
                }
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "message": "upstream failure" })),
                )
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = SnowflakeClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true)
            .unwrap()
            .with_backoff_unit(Duration::from_millis(1));
        let out = client
            .collect(
                "ACME-PROD",
                "OPEN_COMPLIANCE",
                "OPEN_COMPLIANCE_READER",
                "COMPLIANCE_WH",
                &key_path,
                Instant::now() + Duration::from_secs(5),
            )
            .await;

        assert_eq!(out.role_check_error, Some(SourceError::MissingPermission));
        assert!(
            out.missing_roles
                .contains(&ROLE_GOVERNANCE_VIEWER.to_owned())
        );
        assert_eq!(out.users_error, Some(SourceError::MissingPermission));
        assert!(out.unreadable_views.contains(&VIEW_USERS.to_owned()));
        assert_eq!(out.grants_error, Some(SourceError::OutOfLicence));
        assert!(
            out.plan_limited_views
                .contains(&VIEW_GRANTS_TO_USERS.to_owned())
        );
        assert_eq!(
            out.login_history_error,
            Some(SourceError::SourceUnavailable)
        );
        assert!(
            out.unreadable_views
                .contains(&VIEW_LOGIN_HISTORY.to_owned())
        );
    }

    #[tokio::test]
    async fn keypair_jwt_replaces_underscores_with_hyphens_in_account_claims() {
        let pair = test_rsa_keypair();
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("rsa_key.p8");
        std::fs::write(&key_path, &pair.pkcs8_pem).unwrap();

        let expected_fp = BASE64_STANDARD.encode(Sha256::digest(&pair.public_spki_der));
        let token = mint_bearer_token(
            "my_org-my_acct",
            "open_compliance",
            &key_path,
            1_700_000_000,
        )
        .await
        .expect("token");
        let hdr = token.header_value().unwrap();
        let raw_jwt = hdr.to_str().unwrap().strip_prefix("Bearer ").unwrap();

        #[derive(Deserialize)]
        struct Claims {
            iss: String,
            sub: String,
        }
        let mut val = Validation::new(Algorithm::RS256);
        val.validate_exp = false;
        let decoded = decode::<Claims>(
            raw_jwt,
            &DecodingKey::from_rsa_pem(pair.public_pem.as_bytes()).unwrap(),
            &val,
        )
        .unwrap();
        assert_eq!(decoded.claims.sub, "MY-ORG-MY-ACCT.OPEN_COMPLIANCE");
        assert_eq!(
            decoded.claims.iss,
            format!("MY-ORG-MY-ACCT.OPEN_COMPLIANCE.SHA256:{expected_fp}")
        );
    }

    #[tokio::test]
    async fn role_check_uses_relative_database_role_names_and_tzh_colon_tzm_parameters() {
        let pair = test_rsa_keypair();
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.p8");
        std::fs::write(&key_path, &pair.pkcs8_pem).unwrap();

        let seen_requests = Arc::new(tokio::sync::Mutex::new(Vec::<Value>::new()));
        let seen_ref = seen_requests.clone();

        let app = Router::new().route(
            "/api/v2/statements",
            post(move |Json(body): Json<Value>| {
                let seen_ref = seen_ref.clone();
                async move {
                    seen_ref.lock().await.push(body.clone());
                    let stmt = body["statement"].as_str().unwrap_or("");
                    let db = body["database"].as_str().unwrap_or("");
                    if stmt.contains("IS_DATABASE_ROLE_IN_SESSION") {
                        let valid = db == "SNOWFLAKE"
                            && stmt.contains("IS_DATABASE_ROLE_IN_SESSION('SECURITY_VIEWER')")
                            && stmt.contains("IS_DATABASE_ROLE_IN_SESSION('GOVERNANCE_VIEWER')")
                            && stmt.contains("IS_DATABASE_ROLE_IN_SESSION('OBJECT_VIEWER')")
                            && !stmt.contains("'SNOWFLAKE.");
                        let flag = if valid { "true" } else { "false" };
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "resultSetMetaData": {
                                    "rowType": [
                                        {"name": "SECURITY_VIEWER"},
                                        {"name": "GOVERNANCE_VIEWER"},
                                        {"name": "OBJECT_VIEWER"}
                                    ],
                                    "partitionInfo": [{"rowCount": 1}]
                                },
                                "data": [[flag, flag, flag]]
                            })),
                        );
                    }
                    if stmt.contains("ACCOUNT_USAGE.USERS") {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "resultSetMetaData": {
                                    "rowType": [
                                        {"name": "USER_ID"},
                                        {"name": "NAME"},
                                        {"name": "LOGIN_NAME"},
                                        {"name": "DISPLAY_NAME"},
                                        {"name": "EMAIL"},
                                        {"name": "TYPE"},
                                        {"name": "DISABLED"},
                                        {"name": "DELETED_ON"},
                                        {"name": "HAS_MFA"},
                                        {"name": "EXT_AUTHN_DUO"},
                                        {"name": "BYPASS_MFA_UNTIL"},
                                        {"name": "HAS_PASSWORD"},
                                        {"name": "LAST_SUCCESS_LOGIN"}
                                    ],
                                    "partitionInfo": [{"rowCount": 1}]
                                },
                                "data": [[
                                    "1", "ALICE", "ALICE", "Alice", "alice@example.com", "PERSON",
                                    "false", null, "true", "false", null, "true",
                                    "2026-12-10T09:00:00.000+00:00"
                                ]]
                            })),
                        );
                    }
                    if stmt.contains("ACCOUNT_USAGE.GRANTS_TO_USERS") {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "resultSetMetaData": {
                                    "rowType": [
                                        {"name": "ROLE"},
                                        {"name": "GRANTEE_NAME"},
                                        {"name": "GRANTED_TO"}
                                    ],
                                    "partitionInfo": [{"rowCount": 0}]
                                },
                                "data": []
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "resultSetMetaData": {
                                "rowType": [
                                    {"name": "USER_NAME"},
                                    {"name": "EVENT_TIMESTAMP"},
                                    {"name": "FIRST_AUTHENTICATION_FACTOR"},
                                    {"name": "SECOND_AUTHENTICATION_FACTOR"}
                                ],
                                "partitionInfo": [{"rowCount": 1}]
                            },
                            "data": [["ALICE", "2026-12-10T09:00:00.000+0000", "SAML2_ASSERTION", null]]
                        })),
                    )
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = SnowflakeClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true)
            .unwrap()
            .with_backoff_unit(Duration::from_millis(1));
        let out = client
            .collect(
                "ACME-PROD",
                "OPEN_COMPLIANCE",
                "OPEN_COMPLIANCE_READER",
                "COMPLIANCE_WH",
                &key_path,
                Instant::now() + Duration::from_secs(5),
            )
            .await;

        assert!(out.role_check.has_all_required());
        assert_eq!(out.role_check_error, None);
        assert_eq!(out.login_history_error, None);
        assert_eq!(out.login_history.len(), 1);

        let requests = seen_requests.lock().await;
        assert_eq!(requests.len(), 4);
        for req in requests.iter() {
            assert_eq!(req["database"], "SNOWFLAKE");
            assert_eq!(
                req["parameters"]["TIMESTAMP_OUTPUT_FORMAT"],
                "YYYY-MM-DD\"T\"HH24:MI:SS.FF3TZH:TZM"
            );
            assert_eq!(
                req["parameters"]["TIMESTAMP_LTZ_OUTPUT_FORMAT"],
                "YYYY-MM-DD\"T\"HH24:MI:SS.FF3TZH:TZM"
            );
        }
    }

    #[test]
    fn cell_timestamp_parses_snowflake_formats_and_rejects_malformed_values() {
        let expected = DateTime::parse_from_rfc3339("2026-12-10T09:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            cell_timestamp(Some(&json!("2026-12-10T09:00:00.000+0000"))),
            Some(expected)
        );
        assert_eq!(
            cell_timestamp(Some(&json!("2026-12-10T09:00:00+0000"))),
            Some(expected)
        );
        assert_eq!(
            cell_timestamp(Some(&json!("2026-12-10T09:00:00.000+00:00"))),
            Some(expected)
        );
        assert_eq!(
            cell_timestamp(Some(&json!("1765357200000000000"))),
            DateTime::from_timestamp(1_765_357_200, 0)
        );
        assert_eq!(
            cell_timestamp(Some(&json!("1616173619.123000000 1500"))),
            DateTime::from_timestamp(1_616_173_619, 123_000_000)
        );
        assert_eq!(
            cell_timestamp(Some(&json!("1616173619.123 1500"))),
            DateTime::from_timestamp(1_616_173_619, 123_000_000)
        );
        assert_eq!(cell_timestamp(Some(&json!("123.notdigits"))), None);
        assert_eq!(
            cell_timestamp(Some(&json!("1616173619.000000000 badtz"))),
            None
        );
        assert_eq!(cell_timestamp(Some(&json!("not-a-timestamp"))), None);
    }

    #[test]
    fn parse_users_fails_closed_on_malformed_timestamps_and_missing_or_malformed_booleans() {
        let full_cols: Vec<String> = [
            "USER_ID",
            "NAME",
            "LOGIN_NAME",
            "DISPLAY_NAME",
            "EMAIL",
            "TYPE",
            "DISABLED",
            "DELETED_ON",
            "HAS_MFA",
            "EXT_AUTHN_DUO",
            "BYPASS_MFA_UNTIL",
            "HAS_PASSWORD",
            "LAST_SUCCESS_LOGIN",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let base_row = || {
            vec![
                json!("1"),
                json!("ALICE"),
                json!("ALICE"),
                json!("Alice"),
                json!("alice@example.com"),
                json!("PERSON"),
                json!("false"),
                Value::Null,
                json!("true"),
                json!("false"),
                Value::Null,
                json!("true"),
                json!("2026-12-10T09:00:00.000+00:00"),
            ]
        };

        // Malformed non-null BYPASS_MFA_UNTIL, DELETED_ON, LAST_SUCCESS_LOGIN must fail closed.
        for (idx, label) in [
            (7usize, "DELETED_ON"),
            (10usize, "BYPASS_MFA_UNTIL"),
            (12usize, "LAST_SUCCESS_LOGIN"),
        ] {
            let mut row = base_row();
            row[idx] = json!("not-a-timestamp");
            let table = ResultTable {
                columns: full_cols.clone(),
                rows: vec![row],
            };
            assert!(
                parse_users(&table).is_err(),
                "malformed non-null {label} must return Err(())"
            );
        }

        // Missing HAS_PASSWORD column must fail closed.
        let mut cols_no_pw = full_cols.clone();
        cols_no_pw.remove(11);
        let mut row_no_pw = base_row();
        row_no_pw.remove(11);
        assert!(
            parse_users(&ResultTable {
                columns: cols_no_pw,
                rows: vec![row_no_pw],
            })
            .is_err()
        );

        // Unparseable non-null boolean cells must fail closed.
        for (idx, label) in [
            (6usize, "DISABLED"),
            (8usize, "HAS_MFA"),
            (9usize, "EXT_AUTHN_DUO"),
            (11usize, "HAS_PASSWORD"),
        ] {
            let mut row = base_row();
            row[idx] = json!("unexpected-bool");
            let table = ResultTable {
                columns: full_cols.clone(),
                rows: vec![row],
            };
            assert!(
                parse_users(&table).is_err(),
                "unparseable non-null {label} must return Err(())"
            );
        }

        // NULL HAS_PASSWORD fails closed to true (prevents false SsoVerified for PERSON users),
        // while SERVICE users with NULL HAS_PASSWORD still parse cleanly.
        let mut null_pw_person = base_row();
        null_pw_person[11] = Value::Null;
        let mut null_pw_service = base_row();
        null_pw_service[1] = json!("SVC_ETL");
        null_pw_service[5] = json!("SERVICE");
        null_pw_service[11] = Value::Null;
        let parsed = parse_users(&ResultTable {
            columns: full_cols,
            rows: vec![null_pw_person, null_pw_service],
        })
        .expect("NULL HAS_PASSWORD should parse fail-closed");
        assert!(parsed[0].has_password);
        assert!(parsed[1].user_type.is_service());
    }

    #[tokio::test]
    async fn rejects_malformed_and_traversal_statement_handles() {
        let pair = test_rsa_keypair();
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.p8");
        std::fs::write(&key_path, &pair.pkcs8_pem).unwrap();

        let escaped_hits = Arc::new(AtomicUsize::new(0));
        let escaped_ref = escaped_hits.clone();
        let statement_hits = Arc::new(AtomicUsize::new(0));
        let stmt_ref = statement_hits.clone();

        let app = Router::new()
            .route(
                "/api/v2/statements",
                post(move |Json(body): Json<Value>| async move {
                    let stmt = body["statement"].as_str().unwrap_or("");
                    if stmt.contains("IS_DATABASE_ROLE_IN_SESSION") {
                        return (
                            StatusCode::ACCEPTED,
                            Json(json!({ "statementHandle": "../../other-endpoint" })),
                        );
                    }
                    if stmt.contains("ACCOUNT_USAGE.USERS") {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "statementHandle": "abc?partition=99#",
                                "resultSetMetaData": {
                                    "rowType": [{"name": "NAME"}],
                                    "partitionInfo": [{"rowCount": 1}, {"rowCount": 1}]
                                },
                                "data": [["ALICE"]]
                            })),
                        );
                    }
                    if stmt.contains("ACCOUNT_USAGE.GRANTS_TO_USERS") {
                        return (
                            StatusCode::ACCEPTED,
                            Json(json!({ "statementHandle": "" })),
                        );
                    }
                    (
                        StatusCode::ACCEPTED,
                        Json(json!({ "statementHandle": "a".repeat(129) })),
                    )
                }),
            )
            .route(
                "/api/v2/statements/{*rest}",
                get(move || {
                    let stmt_ref = stmt_ref.clone();
                    async move {
                        stmt_ref.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "data": [] })))
                    }
                }),
            )
            .fallback(move || {
                let escaped_ref = escaped_ref.clone();
                async move {
                    escaped_ref.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Json(json!({ "leaked": true })))
                }
            });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = SnowflakeClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true)
            .unwrap()
            .with_backoff_unit(Duration::from_millis(1));
        let out = client
            .collect(
                "ACME-PROD",
                "OPEN_COMPLIANCE",
                "OPEN_COMPLIANCE_READER",
                "COMPLIANCE_WH",
                &key_path,
                Instant::now() + Duration::from_secs(5),
            )
            .await;

        assert_eq!(out.role_check_error, Some(SourceError::SourceUnavailable));
        assert_eq!(out.users_error, Some(SourceError::SourceUnavailable));
        assert_eq!(out.grants_error, Some(SourceError::SourceUnavailable));
        assert_eq!(out.login_history_error, Some(SourceError::SourceUnavailable));
        assert_eq!(escaped_hits.load(Ordering::SeqCst), 0);
        assert_eq!(statement_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn canonical_base_url_rejects_malformed_dns_labels() {
        use super::super::model::canonical_base_url;

        for bad in [
            ".ACME..PROD-",
            "..",
            ".FOO",
            "FOO.",
            "-FOO",
            "FOO-",
            "_FOO",
            "FOO_",
        ] {
            assert!(
                canonical_base_url(bad).is_none(),
                "expected canonical_base_url({bad:?}) to be None"
            );
        }
        assert_eq!(
            canonical_base_url("MY_ORG-MY_ACCT").unwrap().as_str(),
            "https://my-org-my-acct.snowflakecomputing.com/"
        );
        assert_eq!(
            canonical_base_url("XY12345.US-EAST-1").unwrap().as_str(),
            "https://xy12345.us-east-1.snowflakecomputing.com/"
        );
    }
}
