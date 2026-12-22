//! Read-only calls to one Okta org: the token request with a private key JWT client assertion,
//! and GET listings that follow every `next` link. The private key, the assertion and the access
//! token stay in memory: they are never stored, returned or logged.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::time::Instant;
use url::Url;

use super::rules::{Engine, SCOPES, SourceError};

const TOKEN_PATH: &str = "/oauth2/v1/token";
/// Where an org publishes its metadata, with the engine it runs, to anyone.
const ENGINE_PATH: &str = "/.well-known/okta-organization";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Lifetime of a signed client assertion: the one hour Okta's own SDKs give the assertions they
/// sign. The connector signs a fresh one for each token request.
const ASSERTION_LIFETIME_SECONDS: i64 = 3600;
/// The response header that tells when Okta's rate limit window resets, in Unix seconds.
const RATE_LIMIT_RESET: &str = "x-rate-limit-reset";
use open_compliance_connectors::http_support::MAX_PAGES;

/// The service app's private key. Its value never prints.
pub struct PrivateKey(String);

impl fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PrivateKey(..)")
    }
}

impl PrivateKey {
    pub fn new(pem: String) -> Self {
        Self(pem)
    }

    /// The signing key and its algorithm: RS256 for an RSA key, ES256 for a P-256 key.
    fn signer(&self) -> Option<(EncodingKey, Algorithm)> {
        let pem = self.0.trim().as_bytes();
        EncodingKey::from_rsa_pem(pem)
            .map(|key| (key, Algorithm::RS256))
            .or_else(|_| EncodingKey::from_ec_pem(pem).map(|key| (key, Algorithm::ES256)))
            .ok()
    }

    /// Whether the key signs a client assertion. The PEM parser takes any EC key, and only
    /// signing tells a P-256 key from one on another curve, such as P-384.
    pub fn signs(&self) -> bool {
        self.signer().is_some_and(|(encoding, algorithm)| {
            jsonwebtoken::encode(&Header::new(algorithm), &serde_json::json!({}), &encoding).is_ok()
        })
    }
}

/// An access token for the granted scopes. Its value never prints.
pub struct AccessToken {
    value: header::HeaderValue,
    pub granted: Vec<String>,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccessToken")
            .field("granted", &self.granted)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct AssertionClaims<'a> {
    aud: &'a str,
    iss: &'a str,
    sub: &'a str,
    jti: String,
    iat: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct TokenError {
    error: String,
}

/// The part of an org's published metadata that names its engine.
#[derive(Deserialize)]
struct OrgMetadata {
    pipeline: String,
}

/// A listing whose items sit under `value`, as the `iam` operations return them.
#[derive(Deserialize)]
pub(crate) struct ValuePage<T> {
    #[serde(default = "Vec::new")]
    pub(crate) value: Vec<T>,
}

/// One Okta org's Management API.
pub struct Okta {
    client: Client,
    origin: Url,
    max_pages: usize,
}

impl fmt::Debug for Okta {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Okta")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

/// Why a token request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// The key could not be read or does not sign.
    Key,
    /// Okta refused the client or its assertion, such as an expired or removed key.
    Refused,
    /// The app is not granted every requested scope.
    Scope,
    Unavailable,
    /// The token endpoint returned a `2xx` response larger than the deployment limit allows.
    ResponseTooLarge,
}

impl Okta {
    /// The org at `origin`, which must be the org's base URL with no path.
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(open_compliance_core::http_defaults::REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            max_pages: MAX_PAGES,
        })
    }

    pub fn origin(&self) -> &Url {
        &self.origin
    }

    fn token_url(&self) -> Url {
        let mut url = self.origin.clone();
        url.set_path(TOKEN_PATH);
        url
    }

    fn assertion(&self, key: &PrivateKey, client_id: &str, key_id: Option<&str>) -> Option<String> {
        let (encoding, algorithm) = key.signer()?;
        let mut header = Header::new(algorithm);
        header.kid = key_id.map(str::to_owned);
        let now = Utc::now().timestamp();
        let audience = self.token_url();
        let claims = AssertionClaims {
            aud: audience.as_str(),
            iss: client_id,
            sub: client_id,
            jti: crate::access::random_token().ok()?,
            iat: now,
            exp: now + ASSERTION_LIFETIME_SECONDS,
        };
        jsonwebtoken::encode(&header, &claims, &encoding).ok()
    }

    async fn request_token(
        &self,
        key: &PrivateKey,
        client_id: &str,
        key_id: Option<&str>,
        scopes: &[&str],
    ) -> Result<AccessToken, TokenFailure> {
        let assertion = self
            .assertion(key, client_id, key_id)
            .ok_or(TokenFailure::Key)?;
        let scope = scopes.join(" ");
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "client_credentials"),
                ("scope", scope.as_str()),
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", assertion.as_str()),
            ])
            .finish();
        let response = self
            .client
            .post(self.token_url())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| TokenFailure::Unavailable)?;
        let status = response.status();
        // A rate limit or a timeout says nothing about the key: the token endpoint was busy.
        if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::REQUEST_TIMEOUT {
            return Err(TokenFailure::Unavailable);
        }
        if status == StatusCode::BAD_REQUEST {
            let error = open_compliance_core::connector_response_limit::read_error_body(
                response, None, None,
            )
            .await
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<TokenError>(&bytes).ok());
            return Err(match error.as_ref().map(|error| error.error.as_str()) {
                Some("invalid_scope") => TokenFailure::Scope,
                _ => TokenFailure::Refused,
            });
        }
        if status.is_client_error() {
            return Err(TokenFailure::Refused);
        }
        if !status.is_success() {
            return Err(TokenFailure::Unavailable);
        }
        let token_bytes = open_compliance_core::connector_response_limit::read_response_body(
            response, None, None,
        )
        .await
        .map_err(|error| match error {
            open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                TokenFailure::ResponseTooLarge
            }
            open_compliance_core::connector_response_limit::BodyReadError::TimedOut
            | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                TokenFailure::Unavailable
            }
        })?;
        let token: TokenResponse =
            serde_json::from_slice(&token_bytes).map_err(|_| TokenFailure::Unavailable)?;
        let mut value = header::HeaderValue::from_str(&format!("Bearer {}", token.access_token))
            .map_err(|_| TokenFailure::Unavailable)?;
        value.set_sensitive(true);
        let granted = match token.scope {
            Some(scope) => scope.split_whitespace().map(str::to_owned).collect(),
            None => scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        };
        Ok(AccessToken { value, granted })
    }

    /// A token for every scope the app is granted. Okta refuses a request that names a scope
    /// the app lacks, so on that refusal each scope is asked for alone and the token covers the
    /// ones granted; the rest are missing.
    pub async fn token(
        &self,
        key: &PrivateKey,
        client_id: &str,
        key_id: Option<&str>,
    ) -> Result<AccessToken, TokenFailure> {
        match self.request_token(key, client_id, key_id, &SCOPES).await {
            Err(TokenFailure::Scope) => {}
            other => return other,
        }
        let mut granted = Vec::new();
        for scope in SCOPES {
            match self.request_token(key, client_id, key_id, &[scope]).await {
                Ok(_) => granted.push(scope),
                Err(TokenFailure::Scope) => {}
                Err(failure) => return Err(failure),
            }
        }
        if granted.is_empty() {
            return Err(TokenFailure::Scope);
        }
        self.request_token(key, client_id, key_id, &granted).await
    }

    /// A token for one optional scope (such as `okta.logStreams.read`) requested on its own so
    /// an org that has not granted it never fails or slows down the core `okta.admin-mfa` token
    /// request.
    pub async fn token_for_scope(
        &self,
        key: &PrivateKey,
        client_id: &str,
        key_id: Option<&str>,
        scope: &str,
    ) -> Result<AccessToken, TokenFailure> {
        self.request_token(key, client_id, key_id, &[scope]).await
    }

    fn url(&self, path: &str, query: &[(&str, &str)]) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        url
    }

    /// The engine the org runs, from the metadata it publishes without a token: `idx` is
    /// Identity Engine and `v1` is Classic Engine. `None` when the org does not answer, or
    /// names a pipeline this release does not know; the engine is then not known.
    pub(crate) async fn engine(&self, deadline: Instant) -> Option<Engine> {
        let (bytes, _) = self
            .fetch(self.url(ENGINE_PATH, &[]), None, deadline)
            .await
            .ok()??;
        let metadata: OrgMetadata = serde_json::from_slice(&bytes).ok()?;
        match metadata.pipeline.as_str() {
            "idx" => Some(Engine::IdentityEngine),
            "v1" => Some(Engine::Classic),
            _ => None,
        }
    }

    /// One GET with the access token.
    async fn get(
        &self,
        url: Url,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Option<(Vec<u8>, NextLink)>, SourceError> {
        self.fetch(url, Some(token), deadline).await
    }

    /// One GET, with the access token when there is one. A rate limit is waited out until the
    /// reset Okta names, while the wait ends before `deadline`. `None` when the resource does
    /// not exist. With the body comes the Link header's `next` page, or the error that keeps it
    /// from being followed.
    async fn fetch(
        &self,
        url: Url,
        token: Option<&AccessToken>,
        deadline: Instant,
    ) -> Result<Option<(Vec<u8>, NextLink)>, SourceError> {
        loop {
            let mut request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json");
            if let Some(token) = token {
                request = request.header(header::AUTHORIZATION, token.value.clone());
            }
            let response = tokio::time::timeout_at(deadline, request.send())
                .await
                .map_err(|_| SourceError::Unavailable)?
                .map_err(|_| SourceError::Unavailable)?;
            let status = response.status();
            match status {
                StatusCode::OK => {
                    let next = next_link(response.headers(), &url);
                    let bytes = open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .map_err(|err| match err {
                        open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                            SourceError::ResponseTooLarge
                        }
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                        | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                            SourceError::Unavailable
                        }
                    })?;
                    return Ok(Some((bytes, next)));
                }
                StatusCode::NOT_FOUND => return Ok(None),
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::ScopeDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    let wait = response
                        .headers()
                        .get(RATE_LIMIT_RESET)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.trim().parse::<i64>().ok())
                        .and_then(|reset| rate_limit_wait(reset, Utc::now()))
                        .ok_or(SourceError::RateLimited)?;
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                }
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    /// One object. `None` when it does not exist.
    pub(crate) async fn object<T: DeserializeOwned>(
        &self,
        path: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Option<T>, SourceError> {
        let Some((bytes, _)) = self.get(self.url(path, &[]), token, deadline).await? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| SourceError::InvalidResponse)
    }

    /// Every item of a listing, following each `next` link, from the Link header or the body's
    /// `_links`, until none is returned. A relative link is read against the page it came with. A
    /// link to another origin or to a page already read is refused. A `next` link that cannot be
    /// read, or a later page that fails, is a pagination gap: the items already read are not a
    /// complete listing.
    pub(crate) async fn list<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
        items: impl Fn(&[u8]) -> Option<Vec<T>>,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<T>, SourceError> {
        let mut url = self.url(path, query);
        url.set_fragment(None);
        let mut seen = BTreeSet::from([url.to_string()]);
        let mut all = Vec::new();
        let mut first = true;
        let mut pages: usize = 0;
        loop {
            let page = self.get(url.clone(), token, deadline).await;
            let (bytes, header_next) = match page {
                Ok(Some(page)) => page,
                Ok(None) if first => return Err(SourceError::Unavailable),
                Ok(None) => return Err(SourceError::PaginationGap),
                Err(error) if first => return Err(error),
                Err(SourceError::Authentication | SourceError::ScopeDenied) => {
                    return Err(SourceError::PaginationGap);
                }
                Err(SourceError::RateLimited) => return Err(SourceError::RateLimited),
                Err(SourceError::ResponseTooLarge) => return Err(SourceError::ResponseTooLarge),
                Err(_) => return Err(SourceError::PaginationGap),
            };
            first = false;
            pages = pages.checked_add(1).ok_or(SourceError::PaginationGap)?;
            all.extend(items(&bytes).ok_or(SourceError::InvalidResponse)?);
            let next = match header_next? {
                Some(next) => Some(next),
                None => body_next(&bytes, &url)?,
            };
            let Some(mut next) = next else {
                return Ok(all);
            };
            next.set_fragment(None);
            if next.origin() != self.origin.origin() || !seen.insert(next.to_string()) {
                return Err(SourceError::InvalidResponse);
            }
            if pages >= self.max_pages {
                return Err(SourceError::PaginationGap);
            }
            url = next;
        }
    }
}

/// Items of a body that is a JSON array.
pub(crate) fn array<T: DeserializeOwned>(bytes: &[u8]) -> Option<Vec<T>> {
    serde_json::from_slice(bytes).ok()
}

/// Items of a body whose list sits under `value`.
pub(crate) fn value<T: DeserializeOwned>(bytes: &[u8]) -> Option<Vec<T>> {
    serde_json::from_slice::<ValuePage<T>>(bytes)
        .ok()
        .map(|page| page.value)
}

/// The `next` page a response names, or the error that keeps it from being followed.
type NextLink = Result<Option<Url>, SourceError>;

/// How long to wait for a rate limit window that resets in the second `reset` names, in Unix
/// seconds: until that second has passed, since the header counts whole seconds. `None` when
/// that second is already over, so no wait would change the answer, or when it names a time no
/// clock reaches.
fn rate_limit_wait(reset: i64, now: DateTime<Utc>) -> Option<Duration> {
    if reset < now.timestamp() {
        return None;
    }
    let window_over = DateTime::from_timestamp(reset.checked_add(1)?, 0)?;
    (window_over - now).to_std().ok()
}

/// The link-values of one Link header (RFC 8288): split at the commas that are outside a
/// `<...>` target and outside a quoted parameter.
fn link_values(header: &str) -> Vec<&str> {
    let mut values = Vec::new();
    let (mut start, mut in_target, mut in_quote) = (0, false, false);
    for (index, character) in header.char_indices() {
        match character {
            '<' if !in_quote => in_target = true,
            '>' if !in_quote => in_target = false,
            '"' if !in_target => in_quote = !in_quote,
            ',' if !in_target && !in_quote => {
                values.push(&header[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    values.push(&header[start..]);
    values
}

/// Whether a link-value's parameters name the `next` relation.
fn is_next(parameters: &str) -> bool {
    parameters.split(';').any(|parameter| {
        let Some((name, value)) = parameter.split_once('=') else {
            return false;
        };
        name.trim().eq_ignore_ascii_case("rel")
            && value
                .trim()
                .trim_matches('"')
                .split_whitespace()
                .any(|relation| relation.eq_ignore_ascii_case("next"))
    })
}

/// The `rel="next"` target of the Link headers, read against `page`. A `next` link whose target
/// cannot be read is a pagination gap, never the end of the listing.
fn next_link(headers: &header::HeaderMap, page: &Url) -> NextLink {
    for value in headers.get_all(header::LINK) {
        let Ok(value) = value.to_str() else {
            return Err(SourceError::PaginationGap);
        };
        for link in link_values(value) {
            let link = link.trim();
            let (target, parameters) =
                match link.strip_prefix('<').and_then(|rest| rest.split_once('>')) {
                    Some((target, parameters)) => (Some(target), parameters),
                    None => (None, link),
                };
            if !is_next(parameters) {
                continue;
            }
            return target
                .and_then(|target| page.join(target.trim()).ok())
                .map(Some)
                .ok_or(SourceError::PaginationGap);
        }
    }
    Ok(None)
}

/// The `_links.next.href` of a body that pages through `_links`, read against `page`. A `next`
/// whose `href` cannot be read is a pagination gap.
fn body_next(bytes: &[u8], page: &Url) -> NextLink {
    let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(None);
    };
    match body.get("_links").and_then(|links| links.get("next")) {
        None | Some(Value::Null) => Ok(None),
        Some(next) => next
            .get("href")
            .and_then(Value::as_str)
            .and_then(|href| page.join(href.trim()).ok())
            .map(Some)
            .ok_or(SourceError::PaginationGap),
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    use super::*;

    #[test]
    fn signs_and_verifies_es256_client_assertion() {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let okta = Okta::new(Url::parse("https://northwind.okta.example").unwrap()).unwrap();
        let jwt = okta
            .assertion(
                &PrivateKey::new(key_pair.serialize_pem()),
                "okta-client-id",
                Some("key-1"),
            )
            .unwrap();

        let (signing_input, sig_b64) = jwt.rsplit_once('.').unwrap();
        let (header_b64, payload_b64) = signing_input.split_once('.').unwrap();
        assert!(!payload_b64.contains('.'), "JWT must have 3 segments");

        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "key-1");

        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();
        assert_eq!(claims["sub"], "okta-client-id");
        assert_eq!(claims["iss"], "okta-client-id");
        assert_eq!(claims["aud"], okta.token_url().as_str());

        // JWS ES256 requires raw 64-byte IEEE P1363 (r || s) wire encoding, not ASN.1 DER.
        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
        assert_eq!(sig_bytes.len(), 64, "ES256 signature must be 64 raw bytes");

        let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key_pair.public_key_raw());
        verifier
            .verify(signing_input.as_bytes(), &sig_bytes)
            .expect("ring must verify raw 64-byte ES256 signature");

        let mut tampered_sig = sig_bytes.clone();
        tampered_sig[0] ^= 0x01;
        assert!(
            verifier
                .verify(signing_input.as_bytes(), &tampered_sig)
                .is_err(),
            "ring must reject tampered ES256 signature"
        );

        let mut tampered_input = signing_input.as_bytes().to_vec();
        tampered_input[0] ^= 0x01;
        assert!(
            verifier.verify(&tampered_input, &sig_bytes).is_err(),
            "ring must reject tampered ES256 signing input"
        );
    }
}
