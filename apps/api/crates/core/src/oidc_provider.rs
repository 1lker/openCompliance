use std::{fmt, future::Future, pin::Pin, time::Duration};

use openidconnect::{
    AsyncHttpClient, AuthenticationContextClass, AuthorizationCode, ClientId, ClientSecret,
    CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest, HttpResponse, IssuerUrl,
    Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    reqwest,
    url::{Host, Origin, Url},
};

use serde::{Deserialize, Serialize};

pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum byte length of a post-sign-in return address, matching the `/api/oidc/start` form limit.
const MAX_RETURN_TO_BYTES: usize = 1024;

type DiscoveredClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
    EndpointMaybeSet,
>;

pub struct Config<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    pub redirect_uri: &'a str,
    pub required_acr: Option<&'a str>,
    pub allow_loopback_http: bool,
}

impl Config<'_> {
    pub fn validate(&self) -> Result<(), Error> {
        self.validated_urls().map(|_| ())
    }

    fn validated_urls(&self) -> Result<(IssuerUrl, RedirectUrl), Error> {
        if self.client_id.trim().is_empty()
            || self.client_secret.is_some_and(str::is_empty)
            || self.required_acr.is_some_and(|acr| acr.trim().is_empty())
        {
            return Err(Error::InvalidConfig);
        }
        let issuer = IssuerUrl::new(self.issuer.to_owned()).map_err(|_| Error::InvalidConfig)?;
        let redirect =
            RedirectUrl::new(self.redirect_uri.to_owned()).map_err(|_| Error::InvalidConfig)?;
        if issuer.url().query().is_some()
            || !configured_url(issuer.url(), self.allow_loopback_http)
            || !configured_url(redirect.url(), self.allow_loopback_http)
        {
            return Err(Error::InvalidConfig);
        }
        Ok((issuer, redirect))
    }
}

pub struct Provider {
    issuer: IssuerUrl,
    authorization_origin: String,
    client: DiscoveredClient,
    http: BoundedHttp,
    required_acr: Option<String>,
    advertised_acr: Option<Vec<String>>,
}

/// Whether the provider's discovery document lists the authentication context class sign-in requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcrAdvertisement {
    NotRequired,
    Listed,
    NotListed,
    /// The provider does not publish `acr_values_supported`, which the specification makes optional.
    Unpublished,
}

pub struct LoginAttempt {
    pub authorization_url: Url,
    pub pending: PendingLogin,
}

/// Authorization flow material for server-side storage.
#[derive(Serialize, Deserialize)]
pub struct PendingLogin {
    issuer: IssuerUrl,
    state: CsrfToken,
    nonce: Nonce,
    pkce_verifier: PkceCodeVerifier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    return_to: Option<String>,
}

impl PendingLogin {
    pub fn state(&self) -> &str {
        self.state.secret()
    }

    pub fn set_return_to(&mut self, return_to: Option<String>) {
        self.return_to = return_to;
    }

    pub fn return_to(&self) -> Option<&str> {
        self.return_to.as_deref()
    }
}

/// Validates a post-sign-in return address so only a same-origin workspace path is accepted.
///
/// Rejects external URLs, protocol-relative URLs, backslashes, whitespace or control characters,
/// non-ASCII bytes, fragments, dot-segments, encoded path separators or control characters,
/// `/api` and `/assets` routes, and bare home or sign-in notice addresses (so callers fall back
/// to the member's start screen).
pub fn safe_return_to(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > MAX_RETURN_TO_BYTES
        || !raw.starts_with('/')
        || raw.starts_with("//")
        || raw.contains('\\')
        || raw.contains('#')
        || !raw.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }

    let path = raw.split_once('?').map_or(raw, |(path, _)| path);
    if path.contains("//")
        || path.contains(':')
        || path.split('/').any(|s| s == "." || s == "..")
        || has_encoded_path_special(path)
    {
        return None;
    }

    let base = Url::parse("https://open-compliance.invalid").ok()?;
    let parsed = base.join(raw).ok()?;
    if parsed.origin() != base.origin()
        || parsed.host_str() != Some("open-compliance.invalid")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || parsed.path() != path
    {
        return None;
    }

    if is_reserved_prefix(path, "/api") || is_reserved_prefix(path, "/assets") {
        return None;
    }

    if path == "/" {
        parsed.query().filter(|query| !query.is_empty())?;
        if parsed.query_pairs().any(|(key, _)| key == "signIn") {
            return None;
        }
        let view = parsed
            .query_pairs()
            .find_map(|(key, value)| (key == "view").then_some(value))?;
        if view.is_empty() || view == "overview" {
            return None;
        }
    }

    let mut normalized = parsed.path().to_owned();
    if let Some(query) = parsed.query().filter(|query| !query.is_empty()) {
        normalized.push('?');
        normalized.push_str(query);
    }
    (normalized.len() <= MAX_RETURN_TO_BYTES).then_some(normalized)
}

fn is_reserved_prefix(path: &str, prefix: &str) -> bool {
    path.len() >= prefix.len()
        && path.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        && (path.len() == prefix.len() || path.as_bytes()[prefix.len()] == b'/')
}

fn has_encoded_path_special(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let Some(hex) = path.get(index + 1..index + 3) else {
                return true;
            };
            if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return true;
            }
            let Ok(decoded) = u8::from_str_radix(hex, 16) else {
                return true;
            };
            if !decoded.is_ascii_graphic() || matches!(decoded, b'/' | b'\\' | b'.' | b':') {
                return true;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    false
}

pub struct Identity {
    pub issuer: String,
    pub subject: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidConfig,
    Discovery,
    Transport,
    InvalidCallback,
    TokenExchange,
    InvalidIdentity,
}

impl fmt::Display for Error {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::InvalidConfig => "Invalid OIDC configuration",
            Self::Discovery => "OIDC provider discovery failed",
            Self::Transport => "OIDC provider HTTP request failed",
            Self::InvalidCallback => "Invalid OIDC callback",
            Self::TokenExchange => "OIDC authorization code exchange failed",
            Self::InvalidIdentity => "OIDC identity could not be verified",
        })
    }
}

impl std::error::Error for Error {}

impl Provider {
    pub async fn discover(config: Config<'_>) -> Result<Self, Error> {
        let (issuer, redirect) = config.validated_urls()?;

        let loopback_origin = (issuer.url().scheme() == "http").then(|| issuer.url().origin());
        let http = BoundedHttp {
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .https_only(loopback_origin.is_none())
                .connect_timeout(CONNECT_TIMEOUT)
                .timeout(REQUEST_TIMEOUT)
                .build()
                .map_err(|_| Error::Transport)?,
            loopback_origin,
        };
        let metadata = CoreProviderMetadata::discover_async(issuer.clone(), &http)
            .await
            .map_err(|_| Error::Discovery)?;
        if !http.allows(metadata.authorization_endpoint().url()) {
            return Err(Error::Discovery);
        }
        let authorization_origin = metadata
            .authorization_endpoint()
            .url()
            .origin()
            .ascii_serialization();
        let token_endpoint = metadata
            .token_endpoint()
            .filter(|endpoint| http.allows(endpoint.url()))
            .cloned()
            .ok_or(Error::Discovery)?;
        let advertised_acr = metadata.acr_values_supported().map(|values| {
            values
                .iter()
                .map(|value| value.as_str().to_owned())
                .collect::<Vec<_>>()
        });
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(config.client_id.to_owned()),
            config
                .client_secret
                .map(|secret| ClientSecret::new(secret.to_owned())),
        )
        .set_token_uri(token_endpoint)
        .set_redirect_uri(redirect);

        Ok(Self {
            issuer,
            authorization_origin,
            client,
            http,
            required_acr: config.required_acr.map(str::to_owned),
            advertised_acr,
        })
    }

    /// ASCII-serialized origin (`scheme://host[:port]`) of the discovered authorization endpoint.
    pub(crate) fn authorization_origin(&self) -> &str {
        &self.authorization_origin
    }

    pub fn acr_advertisement(&self) -> AcrAdvertisement {
        match (&self.required_acr, &self.advertised_acr) {
            (None, _) => AcrAdvertisement::NotRequired,
            (Some(_), None) => AcrAdvertisement::Unpublished,
            (Some(required), Some(values)) if values.iter().any(|value| value == required) => {
                AcrAdvertisement::Listed
            }
            (Some(_), Some(_)) => AcrAdvertisement::NotListed,
        }
    }

    pub fn begin(&self) -> LoginAttempt {
        let (challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge);
        if let Some(acr) = &self.required_acr {
            request = request.add_auth_context_value(AuthenticationContextClass::new(acr.clone()));
        }
        let (authorization_url, state, nonce) = request.url();
        LoginAttempt {
            authorization_url,
            pending: PendingLogin {
                issuer: self.issuer.clone(),
                state,
                nonce,
                pkce_verifier,
                return_to: None,
            },
        }
    }

    pub async fn complete(
        &self,
        code: String,
        callback_state: &str,
        pending: PendingLogin,
    ) -> Result<Identity, Error> {
        if pending.issuer != self.issuer
            || pending.state != CsrfToken::new(callback_state.to_owned())
            || code.is_empty()
        {
            return Err(Error::InvalidCallback);
        }
        let token = self
            .client
            .exchange_code(AuthorizationCode::new(code))
            .set_pkce_verifier(pending.pkce_verifier)
            .request_async(&self.http)
            .await
            .map_err(|_| Error::TokenExchange)?;
        let verifier = self.client.id_token_verifier();
        let claims = token
            .id_token()
            .ok_or(Error::InvalidIdentity)?
            .claims(&verifier, &pending.nonce)
            .map_err(|_| Error::InvalidIdentity)?;
        let subject = claims.subject().as_str();
        if subject.is_empty()
            || subject.len() > 255
            || !subject.is_ascii()
            || self.required_acr.as_deref().is_some_and(|required| {
                claims
                    .auth_context_ref()
                    .is_none_or(|acr| acr.as_str() != required)
            })
        {
            return Err(Error::InvalidIdentity);
        }
        Ok(Identity {
            issuer: claims.issuer().as_str().to_owned(),
            subject: subject.to_owned(),
        })
    }
}

struct BoundedHttp {
    client: reqwest::Client,
    loopback_origin: Option<Origin>,
}

impl BoundedHttp {
    fn allows(&self, url: &Url) -> bool {
        let own_loopback = self
            .loopback_origin
            .as_ref()
            .is_some_and(|origin| *origin == url.origin());
        configured_url(url, own_loopback)
    }

    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, Error> {
        let request = reqwest::Request::try_from(request).map_err(|_| Error::Transport)?;
        if !self.allows(request.url()) {
            return Err(Error::Transport);
        }
        let response = self
            .client
            .execute(request)
            .await
            .map_err(|_| Error::Transport)?;
        let status = response.status();
        if status.is_redirection() {
            return Err(Error::Transport);
        }
        let headers = response.headers().clone();

        let body = crate::connector_response_limit::read_response_body(
            response,
            None,
            Some(MAX_RESPONSE_BYTES),
        )
        .await
        .map_err(|_| Error::Transport)?;

        let mut bounded = HttpResponse::new(body);
        *bounded.status_mut() = status;
        *bounded.headers_mut() = headers;
        Ok(bounded)
    }
}

impl<'a> AsyncHttpClient<'a> for BoundedHttp {
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Error>> + Send + 'a>>;

    fn call(&'a self, request: HttpRequest) -> Self::Future {
        Box::pin(self.send(request))
    }
}

fn configured_url(url: &Url, allow_loopback_http: bool) -> bool {
    let Some(host) = url.host() else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" if allow_loopback_http => match host {
            Host::Domain(host) => host == "localhost",
            Host::Ipv4(host) => host.is_loopback(),
            Host::Ipv6(host) => host.is_loopback(),
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use axum::{
        Router,
        http::{HeaderMap, StatusCode, header},
        response::{IntoResponse, Response},
        routing::{get, post},
    };
    use chrono::Utc;
    use openidconnect::{
        Audience, EmptyAdditionalClaims, StandardClaims, SubjectIdentifier,
        core::{CoreHmacKey, CoreIdToken, CoreIdTokenClaims, CoreJwsSigningAlgorithm},
        url::form_urlencoded,
    };

    use super::*;

    const CLIENT_ID: &str = "fixture-client";
    const CLIENT_SECRET: &str = "synthetic-client-secret-for-test-only";
    const REDIRECT: &str = "http://127.0.0.1:19888/api/oidc/callback?route=fixture";
    const ACR: &str = "fixture-high-assurance";

    #[derive(Clone, Copy)]
    enum Discovery {
        Valid,
        ValidOversized,
        Redirect,
        Oversized,
        WrongIssuer,
        UnsafeAuthorization,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Token {
        Valid,
        WrongSignature,
        WrongIssuer,
        WrongAudience,
        Expired,
        WrongNonce,
        MissingNonce,
        WrongAcr,
        MissingAcr,
        EmptySubject,
        NonAsciiSubject,
        MissingIdentity,
    }

    struct ExpectedExchange {
        challenge: String,
        response: String,
    }

    struct Fixture {
        issuer: String,
        exchange: Arc<Mutex<Option<ExpectedExchange>>>,
        redirected: Arc<AtomicUsize>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Fixture {
        async fn start(mode: Discovery) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let issuer = format!("http://{}/realms/fixture", listener.local_addr().unwrap());
            let discovery_issuer = issuer.clone();
            let redirected = Arc::new(AtomicUsize::new(0));
            let redirected_count = redirected.clone();
            let exchange = Arc::new(Mutex::new(None));
            let expected = exchange.clone();
            let server = Router::new()
                .route(
                    "/realms/fixture/.well-known/openid-configuration",
                    get(move || async move {
                        match mode {
                            Discovery::Redirect => (
                                StatusCode::FOUND,
                                [(header::LOCATION, format!("{discovery_issuer}/redirected"))],
                            )
                                .into_response(),
                            Discovery::Oversized => json("x".repeat(MAX_RESPONSE_BYTES + 1)),
                            Discovery::ValidOversized => {
                                let padding = "x".repeat(MAX_RESPONSE_BYTES + 128);
                                json(format!(
                                    r#"{{
                                "issuer":"{discovery_issuer}",
                                "authorization_endpoint":"{discovery_issuer}/authorization",
                                "token_endpoint":"{discovery_issuer}/token",
                                "jwks_uri":"{discovery_issuer}/keys",
                                "response_types_supported":["code"],
                                "subject_types_supported":["public"],
                                "id_token_signing_alg_values_supported":["HS256"],
                                "padding":"{padding}"
                            }}"#
                                ))
                            }
                            _ => {
                                let claimed_issuer = if matches!(mode, Discovery::WrongIssuer) {
                                    format!("{discovery_issuer}/other")
                                } else {
                                    discovery_issuer.clone()
                                };
                                let authorization =
                                    if matches!(mode, Discovery::UnsafeAuthorization) {
                                        "http://example.invalid/authorization".to_owned()
                                    } else {
                                        format!("{discovery_issuer}/authorization")
                                    };
                                json(format!(
                                    r#"{{
                                "issuer":"{claimed_issuer}",
                                "authorization_endpoint":"{authorization}",
                                "token_endpoint":"{discovery_issuer}/token",
                                "jwks_uri":"{discovery_issuer}/keys",
                                "response_types_supported":["code"],
                                "subject_types_supported":["public"],
                                "id_token_signing_alg_values_supported":["HS256"]
                            }}"#
                                ))
                            }
                        }
                    }),
                )
                .route(
                    "/realms/fixture/keys",
                    get(|| async { json(r#"{"keys":[]}"#.to_owned()) }),
                )
                .route(
                    "/realms/fixture/redirected",
                    get(move || async move {
                        redirected_count.fetch_add(1, Ordering::Relaxed);
                        StatusCode::OK
                    }),
                )
                .route(
                    "/realms/fixture/token",
                    post(move |headers: HeaderMap, body: String| async move {
                        let Some(ExpectedExchange {
                            challenge,
                            response,
                        }) = expected.lock().unwrap().take()
                        else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let fields =
                            form_urlencoded::parse(body.as_bytes()).collect::<BTreeMap<_, _>>();
                        let Some(proof) = fields.get("code_verifier") else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        if PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(
                            proof.to_string(),
                        ))
                        .as_str()
                            != challenge
                            || fields.get("redirect_uri").map(|value| value.as_ref())
                                != Some(REDIRECT)
                            || fields.get("code").map(|value| value.as_ref())
                                != Some("fixture-code")
                            || !headers.contains_key(header::AUTHORIZATION)
                        {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                        json(response)
                    }),
                );
            let server = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
            Self {
                issuer,
                exchange,
                redirected,
                server,
            }
        }

        fn config(&self, required_acr: Option<&'static str>) -> Config<'_> {
            Config {
                issuer: &self.issuer,
                client_id: CLIENT_ID,
                client_secret: Some(CLIENT_SECRET),
                redirect_uri: REDIRECT,
                required_acr,
                allow_loopback_http: true,
            }
        }

        fn prepare(&self, attempt: &LoginAttempt, variant: Token) -> String {
            let params = attempt
                .authorization_url
                .query_pairs()
                .collect::<BTreeMap<_, _>>();
            let now = Utc::now();
            let issuer = if variant == Token::WrongIssuer {
                format!("{}/other", self.issuer)
            } else {
                self.issuer.clone()
            };
            let audience = if variant == Token::WrongAudience {
                "other-client"
            } else {
                CLIENT_ID
            };
            let subject = match variant {
                Token::EmptySubject => "",
                Token::NonAsciiSubject => "sübject",
                _ => "immutable-subject",
            };
            let nonce = match variant {
                Token::WrongNonce => Some(Nonce::new("other-nonce".to_owned())),
                Token::MissingNonce => None,
                _ => Some(Nonce::new(params["nonce"].to_string())),
            };
            let acr = match variant {
                Token::WrongAcr => Some(AuthenticationContextClass::new(
                    "lower-assurance".to_owned(),
                )),
                Token::MissingAcr => None,
                _ => Some(AuthenticationContextClass::new(ACR.to_owned())),
            };
            let expiry_seconds = if variant == Token::Expired { -60 } else { 300 };
            let signing_key = if variant == Token::WrongSignature {
                "synthetic-wrong-key"
            } else {
                CLIENT_SECRET
            };
            let claims = CoreIdTokenClaims::new(
                IssuerUrl::new(issuer).unwrap(),
                vec![Audience::new(audience.to_owned())],
                now + chrono::Duration::seconds(expiry_seconds),
                now - chrono::Duration::seconds(90),
                StandardClaims::new(SubjectIdentifier::new(subject.to_owned())),
                EmptyAdditionalClaims {},
            )
            .set_nonce(nonce)
            .set_auth_context_ref(acr);
            let token = CoreIdToken::new(
                claims,
                &CoreHmacKey::new(signing_key.as_bytes().to_vec()),
                CoreJwsSigningAlgorithm::HmacSha256,
                None,
                None,
            )
            .unwrap();
            let response = if variant == Token::MissingIdentity {
                r#"{"access_token":"synthetic","token_type":"Bearer"}"#.to_owned()
            } else {
                format!(
                    r#"{{"access_token":"synthetic","token_type":"Bearer","id_token":"{token}"}}"#
                )
            };
            *self.exchange.lock().unwrap() = Some(ExpectedExchange {
                challenge: params["code_challenge"].to_string(),
                response,
            });
            assert!(params["state"] == attempt.pending.state());
            attempt.pending.state().to_owned()
        }
    }

    fn json(body: String) -> Response {
        ([(header::CONTENT_TYPE, "application/json")], body).into_response()
    }

    #[tokio::test]
    async fn completes_a_pkce_code_exchange_for_the_exact_configured_redirect_and_identity() {
        let fixture = Fixture::start(Discovery::Valid).await;
        let provider = Provider::discover(fixture.config(Some(ACR))).await.unwrap();
        let attempt = provider.begin();
        let query = attempt
            .authorization_url
            .query_pairs()
            .collect::<BTreeMap<_, _>>();
        assert_eq!(query["scope"], "openid");
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["redirect_uri"], REDIRECT);
        assert_eq!(query["acr_values"], ACR);
        let other = provider.begin();
        let other_query = other
            .authorization_url
            .query_pairs()
            .collect::<BTreeMap<_, _>>();
        for key in ["state", "nonce", "code_challenge"] {
            assert!(query[key] != other_query[key]);
        }

        let state = fixture.prepare(&attempt, Token::Valid);
        let serialized = axum::Json(attempt.pending).into_response().into_body();
        let bytes = axum::body::to_bytes(serialized, 1024).await.unwrap();
        let pending = axum::Json::<PendingLogin>::from_bytes(&bytes).unwrap().0;
        let identity = provider
            .complete("fixture-code".to_owned(), &state, pending)
            .await
            .unwrap();
        assert_eq!(identity.issuer, fixture.issuer);
        assert_eq!(identity.subject, "immutable-subject");
    }

    #[tokio::test]
    async fn validates_state_before_contacting_the_token_endpoint() {
        let fixture = Fixture::start(Discovery::Valid).await;
        let provider = Provider::discover(fixture.config(None)).await.unwrap();
        let attempt = provider.begin();
        fixture.prepare(&attempt, Token::Valid);
        assert!(matches!(
            provider
                .complete("fixture-code".to_owned(), "other-state", attempt.pending)
                .await,
            Err(Error::InvalidCallback)
        ));
        assert!(fixture.exchange.lock().unwrap().is_some());
    }

    #[tokio::test]
    async fn rejects_invalid_signatures_claims_and_missing_identity_tokens() {
        let fixture = Fixture::start(Discovery::Valid).await;
        let provider = Provider::discover(fixture.config(Some(ACR))).await.unwrap();
        for variant in [
            Token::WrongSignature,
            Token::WrongIssuer,
            Token::WrongAudience,
            Token::Expired,
            Token::WrongNonce,
            Token::MissingNonce,
            Token::WrongAcr,
            Token::MissingAcr,
            Token::EmptySubject,
            Token::NonAsciiSubject,
            Token::MissingIdentity,
        ] {
            let attempt = provider.begin();
            let state = fixture.prepare(&attempt, variant);
            assert!(matches!(
                provider
                    .complete("fixture-code".to_owned(), &state, attempt.pending)
                    .await,
                Err(Error::InvalidIdentity)
            ));
        }
    }

    #[tokio::test]
    async fn does_not_require_an_acr_unless_configured() {
        let fixture = Fixture::start(Discovery::Valid).await;
        let provider = Provider::discover(fixture.config(None)).await.unwrap();
        let attempt = provider.begin();
        assert!(
            !attempt
                .authorization_url
                .query_pairs()
                .any(|(name, _)| name == "acr_values")
        );
        let state = fixture.prepare(&attempt, Token::MissingAcr);
        assert!(
            provider
                .complete("fixture-code".to_owned(), &state, attempt.pending)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn rejects_redirecting_oversized_or_inconsistent_discovery() {
        for mode in [
            Discovery::Redirect,
            Discovery::Oversized,
            Discovery::WrongIssuer,
            Discovery::UnsafeAuthorization,
        ] {
            let fixture = Fixture::start(mode).await;
            assert!(matches!(
                Provider::discover(fixture.config(None)).await,
                Err(Error::Discovery)
            ));
            assert_eq!(fixture.redirected.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn permits_plain_http_only_for_the_explicit_loopback_issuer() {
        let fixture = Fixture::start(Discovery::Valid).await;
        let mut disabled = fixture.config(None);
        disabled.allow_loopback_http = false;
        assert!(matches!(
            Provider::discover(disabled).await,
            Err(Error::InvalidConfig)
        ));
        let mut remote = fixture.config(None);
        remote.issuer = "http://example.invalid/realm";
        assert!(matches!(
            Provider::discover(remote).await,
            Err(Error::InvalidConfig)
        ));
        let mut fragmented = fixture.config(None);
        fragmented.redirect_uri = "http://127.0.0.1:19888/callback#fragment";
        assert!(matches!(
            Provider::discover(fragmented).await,
            Err(Error::InvalidConfig)
        ));
        let provider = Provider::discover(fixture.config(None)).await.unwrap();
        assert!(
            !provider
                .http
                .allows(&Url::parse("http://127.0.0.1:1/keys").unwrap())
        );
        assert!(
            !provider
                .http
                .allows(&Url::parse("https://user:pass@example.invalid/keys").unwrap())
        );
    }

    #[tokio::test]
    async fn pending_login_round_trips_return_to_and_deserializes_legacy_records() {
        let fixture = Fixture::start(Discovery::Valid).await;
        let provider = Provider::discover(fixture.config(None)).await.unwrap();

        let mut attempt = provider.begin();
        assert_eq!(attempt.pending.return_to(), None);
        let without_return = serde_json::to_string(&attempt.pending).unwrap();
        assert!(!without_return.contains("return_to"));
        let decoded_without: PendingLogin = serde_json::from_str(&without_return).unwrap();
        assert_eq!(decoded_without.return_to(), None);

        attempt
            .pending
            .set_return_to(safe_return_to("/controls?control=ctrl-1"));
        let with_return = serde_json::to_string(&attempt.pending).unwrap();
        let decoded_with: PendingLogin = serde_json::from_str(&with_return).unwrap();
        assert_eq!(decoded_with.return_to(), Some("/controls?control=ctrl-1"));
    }

    #[tokio::test]
    async fn deployment_limit_replaces_built_in_limit_and_unset_preserves_it() {
        let valid_fixture = Fixture::start(Discovery::Valid).await;
        let oversized_fixture = Fixture::start(Discovery::ValidOversized).await;

        // Unset keeps the built-in 256 KiB limit: a valid >256 KiB discovery document is rejected.
        crate::connector_response_limit::with_limit_for_tests(None, async {
            assert!(matches!(
                Provider::discover(oversized_fixture.config(None)).await,
                Err(Error::Discovery)
            ));
        })
        .await;

        // Setting a smaller deployment limit tightens discovery below the built-in cap.
        crate::connector_response_limit::with_limit_for_tests(Some(64), async {
            assert!(matches!(
                Provider::discover(valid_fixture.config(None)).await,
                Err(Error::Discovery)
            ));
        })
        .await;

        // Setting a larger deployment limit replaces the built-in 256 KiB cap.
        crate::connector_response_limit::with_limit_for_tests(
            Some(MAX_RESPONSE_BYTES + 4096),
            async {
                assert!(
                    Provider::discover(oversized_fixture.config(None))
                        .await
                        .is_ok()
                );
            },
        )
        .await;
    }
}
