use std::{fmt, future::Future, net::SocketAddr, pin::Pin, sync::Arc};

use base64::Engine as _;

use openidconnect::{
    AsyncHttpClient, AuthenticationContextClass, AuthorizationCode, ClientId, ClientSecret,
    CsrfToken, EndUserEmail, EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest,
    HttpResponse, IssuerUrl, LocalizedClaim, Nonce, OAuth2TokenResponse, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, RequestTokenError, Scope, TokenResponse,
    core::{
        CoreAuthenticationFlow, CoreClient, CoreIdTokenClaims, CoreProviderMetadata,
        CoreUserInfoClaims,
    },
    reqwest,
    url::{Host, Origin, Url},
};

use serde::{Deserialize, Serialize};

use crate::{
    http_defaults::{CONNECT_TIMEOUT, REQUEST_TIMEOUT},
    limits, net_guard, validation,
};

pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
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
    /// Person's display name from the sign-in provider: `name` (or given/family name), falling
    /// back to `preferred_username`, then `email`. `None` only when the provider sent none of them.
    pub display_name: Option<String>,
    /// Validated email address from the provider's `email` claim, when present.
    pub email: Option<String>,
    /// Whether the sign-in used a second factor, by the authentication context the deployment
    /// requires or by the ID token's `amr` claim (RFC 8176). `None` when neither settles it.
    pub second_factor: Option<bool>,
    /// The ID token's `hd` claim, lower case: the Google Workspace domain that manages the
    /// account, which Google states for no other account.
    pub hosted_domain: Option<String>,
}

/// The `hd` claim of an ID token whose signature and claims were already checked.
fn hosted_domain(id_token: &str) -> Option<String> {
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id_token.split('.').nth(1)?)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    let domain = claims.get("hd")?.as_str()?.trim().to_ascii_lowercase();
    (!domain.is_empty() && domain.len() <= 253).then_some(domain)
}

/// Whether Google itself runs the mailbox of `email`, so that its statement that the address is
/// verified holds today: a gmail.com address, or an address in the Google Workspace domain
/// that manages the account (the `hd` claim). Any other address was checked once, when the
/// Google account was made, and may belong to somebody else by now.
pub fn google_runs_mailbox(email: &str, hosted_domain: Option<&str>) -> bool {
    let Some((_, domain)) = email.rsplit_once('@') else {
        return false;
    };
    let domain = domain.to_ascii_lowercase();
    domain == "gmail.com"
        || domain == "googlemail.com"
        || hosted_domain.is_some_and(|hosted| hosted == domain)
}

/// Resolves names for a client that may reach public addresses only. A name with an address
/// that is not public resolves to nothing, each time a connection is made: a name that pointed
/// somewhere public when it was saved cannot be turned inward later.
struct PublicNames;

impl reqwest::dns::Resolve for PublicNames {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if found.is_empty()
                || found
                    .iter()
                    .any(|address| net_guard::is_non_public_ip(address.ip()))
            {
                return Err("the name does not resolve to public addresses only".into());
            }
            Ok(Box::new(found.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The kind of factor an `amr` value (RFC 8176) names: something the person knows, has, or is.
/// `None` for a value that names no one factor, or that this list does not know.
fn factor_kind(method: &str) -> Option<u8> {
    match method {
        "pwd" | "pin" | "kba" => Some(0),
        "otp" | "sms" | "tel" | "hwk" | "swk" | "sc" => Some(1),
        "fpt" | "face" | "iris" | "retina" | "vbm" => Some(2),
        _ => None,
    }
}

/// Whether a sign-in used a second factor. Yes when the deployment requires an authentication
/// context (the callback refuses a token without it), when `amr` names `mfa`, or when it names
/// factors of two kinds. No only when every `amr` value is a known method of one kind. Otherwise
/// the sign-in does not say, and the answer is `None`.
fn second_factor(methods: Option<&[&str]>, acr_required: bool) -> Option<bool> {
    if acr_required {
        return Some(true);
    }
    let methods = methods.filter(|methods| !methods.is_empty())?;
    if methods.contains(&"mfa") {
        return Some(true);
    }
    let kinds: Vec<Option<u8>> = methods.iter().map(|method| factor_kind(method)).collect();
    let mut known: Vec<u8> = kinds.iter().flatten().copied().collect();
    known.sort_unstable();
    known.dedup();
    if known.len() >= 2 {
        Some(true)
    } else if known.len() == 1 && kinds.iter().all(Option::is_some) {
        Some(false)
    } else {
        None
    }
}

#[derive(Default)]
struct PersonClaims {
    full_name: Option<String>,
    username: Option<String>,
    email: Option<String>,
}

fn pick_localized<T>(
    claim: Option<&LocalizedClaim<T>>,
    as_str: impl Fn(&T) -> &str,
) -> Option<String> {
    let claim = claim?;
    if let Some(value) = claim
        .get(None)
        .and_then(|value| validation::single_line_text(as_str(value), limits::TITLE_MAX))
    {
        return Some(value);
    }
    let mut localized: Vec<_> = claim
        .iter()
        .filter_map(|(tag, value)| {
            validation::single_line_text(as_str(value), limits::TITLE_MAX)
                .map(|text| (tag.map(|language| language.as_str()).unwrap_or(""), text))
        })
        .collect();
    localized.sort_by(|left, right| left.0.cmp(right.0));
    localized.into_iter().next().map(|(_, text)| text)
}

fn full_name_from_parts(
    name: Option<String>,
    given: Option<String>,
    family: Option<String>,
) -> Option<String> {
    if name.is_some() {
        return name;
    }
    match (given, family) {
        (Some(given), Some(family)) => {
            let combined = format!("{given} {family}");
            validation::single_line_text(&combined, limits::TITLE_MAX).or(Some(given))
        }
        (Some(part), None) | (None, Some(part)) => Some(part),
        (None, None) => None,
    }
}

fn verified_email(email: Option<&EndUserEmail>, email_verified: Option<bool>) -> Option<String> {
    if email_verified != Some(true) {
        return None;
    }
    email.and_then(|value| validation::valid_email(value.as_str()))
}

impl PersonClaims {
    fn from_id_token(claims: &CoreIdTokenClaims) -> Self {
        Self {
            full_name: full_name_from_parts(
                pick_localized(claims.name(), |value| value.as_str()),
                pick_localized(claims.given_name(), |value| value.as_str()),
                pick_localized(claims.family_name(), |value| value.as_str()),
            ),
            username: claims
                .preferred_username()
                .and_then(|value| validation::single_line_text(value.as_str(), limits::TITLE_MAX)),
            email: verified_email(claims.email(), claims.email_verified()),
        }
    }

    fn from_user_info(claims: &CoreUserInfoClaims) -> Self {
        Self {
            full_name: full_name_from_parts(
                pick_localized(claims.name(), |value| value.as_str()),
                pick_localized(claims.given_name(), |value| value.as_str()),
                pick_localized(claims.family_name(), |value| value.as_str()),
            ),
            username: claims
                .preferred_username()
                .and_then(|value| validation::single_line_text(value.as_str(), limits::TITLE_MAX)),
            email: verified_email(claims.email(), claims.email_verified()),
        }
    }

    fn fill_missing(self, other: Self) -> Self {
        Self {
            full_name: self.full_name.or(other.full_name),
            username: self.username.or(other.username),
            email: self.email.or(other.email),
        }
    }

    fn into_display_name_and_email(self) -> (Option<String>, Option<String>) {
        let email_as_display = self
            .email
            .as_deref()
            .and_then(|value| validation::single_line_text(value, limits::TITLE_MAX));
        let display_name = self.full_name.or(self.username).or(email_as_display);
        (display_name, self.email)
    }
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
        Self::discover_within(config, false).await
    }

    /// Like [`Provider::discover`], for an issuer somebody typed into the app: the provider is
    /// read, and later asked, at public addresses only. That holds for every address its own
    /// description names (token, keys, user information), whenever a connection is made.
    pub async fn discover_public(config: Config<'_>) -> Result<Self, Error> {
        Self::discover_within(config, true).await
    }

    async fn discover_within(config: Config<'_>, public_only: bool) -> Result<Self, Error> {
        let (issuer, redirect) = config.validated_urls()?;

        let loopback_origin = (issuer.url().scheme() == "http").then(|| issuer.url().origin());
        let mut client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(loopback_origin.is_none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT);
        if public_only {
            client = client.dns_resolver(Arc::new(PublicNames));
        }
        let http = BoundedHttp {
            client: client.build().map_err(|_| Error::Transport)?,
            loopback_origin,
            public_only,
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
            .add_scope(Scope::new("profile".to_owned()))
            .add_scope(Scope::new("email".to_owned()))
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
            .map_err(|error| match error {
                RequestTokenError::Request(_) => Error::Transport,
                _ => Error::TokenExchange,
            })?;
        let verifier = self.client.id_token_verifier();
        let claims = token
            .id_token()
            .ok_or(Error::InvalidIdentity)?
            .claims(&verifier, &pending.nonce)
            .map_err(|_| Error::InvalidIdentity)?;
        let hosted_domain = token
            .id_token()
            .and_then(|id_token| hosted_domain(&id_token.to_string()));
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
        let methods: Option<Vec<&str>> = claims
            .auth_method_refs()
            .map(|methods| methods.iter().map(|method| method.as_str()).collect());
        let second_factor = second_factor(methods.as_deref(), self.required_acr.is_some());
        let id_claims = PersonClaims::from_id_token(claims);
        let user_info_claims =
            if id_claims.full_name.is_none()
                && self
                    .client
                    .user_info_url()
                    .is_some_and(|url| self.http.allows(url.url()))
            {
                match self
                    .client
                    .user_info(token.access_token().clone(), Some(claims.subject().clone()))
                {
                    Ok(request) => request.request_async(&self.http).await.ok().map(
                        |user_info: CoreUserInfoClaims| PersonClaims::from_user_info(&user_info),
                    ),
                    Err(_) => None,
                }
            } else {
                None
            };
        let (display_name, email) = match user_info_claims {
            Some(user_info) => id_claims.fill_missing(user_info),
            None => id_claims,
        }
        .into_display_name_and_email();
        Ok(Identity {
            issuer: claims.issuer().as_str().to_owned(),
            subject: subject.to_owned(),
            display_name,
            email,
            second_factor,
            hosted_domain,
        })
    }
}

struct BoundedHttp {
    client: reqwest::Client,
    loopback_origin: Option<Origin>,
    /// Whether only public addresses are reached. Names are checked as they resolve; an address
    /// written out in a URL is checked here.
    public_only: bool,
}

impl BoundedHttp {
    fn allows(&self, url: &Url) -> bool {
        let own_loopback = self
            .loopback_origin
            .as_ref()
            .is_some_and(|origin| *origin == url.origin());
        let written_address = match url.host() {
            Some(Host::Ipv4(address)) => Some(std::net::IpAddr::V4(address)),
            Some(Host::Ipv6(address)) => Some(std::net::IpAddr::V6(address)),
            _ => None,
        };
        if self.public_only
            && (own_loopback || written_address.is_some_and(net_guard::is_non_public_ip))
        {
            return false;
        }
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
mod second_factor_tests {
    use super::second_factor;

    #[test]
    fn a_sign_in_names_a_second_factor_by_its_methods_or_by_the_required_context() {
        assert_eq!(second_factor(Some(&["pwd", "mfa"][..]), false), Some(true));
        assert_eq!(second_factor(Some(&["pwd", "otp"][..]), false), Some(true));
        assert_eq!(second_factor(Some(&["hwk", "fpt"][..]), false), Some(true));
        // One known method, or several of one kind, is one factor.
        assert_eq!(second_factor(Some(&["pwd"][..]), false), Some(false));
        assert_eq!(second_factor(Some(&["otp"][..]), false), Some(false));
        assert_eq!(second_factor(Some(&["sms", "tel"][..]), false), Some(false));
        // A value this list does not know leaves the answer open.
        assert_eq!(second_factor(Some(&["ngcmfa"][..]), false), None);
        assert_eq!(second_factor(Some(&["hwk", "user"][..]), false), None);
        assert_eq!(second_factor(Some(&["mca"][..]), false), None);
        assert_eq!(second_factor(Some(&[][..]), false), None);
        assert_eq!(second_factor(None, false), None);
        // The required authentication context is the approved MFA flow, whatever `amr` says.
        assert_eq!(second_factor(Some(&["pwd"][..]), true), Some(true));
        assert_eq!(second_factor(None, true), Some(true));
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
        Audience, EmptyAdditionalClaims, EndUserEmail, EndUserFamilyName, EndUserGivenName,
        EndUserName, EndUserUsername, LanguageTag, StandardClaims, SubjectIdentifier,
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
        ValidWithUserInfo,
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
        userinfo: Arc<Mutex<Option<(StatusCode, String)>>>,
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
            let userinfo: Arc<Mutex<Option<(StatusCode, String)>>> = Arc::new(Mutex::new(None));
            let expected_userinfo = userinfo.clone();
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
                                let userinfo_field = if matches!(mode, Discovery::ValidWithUserInfo)
                                {
                                    format!(r#","userinfo_endpoint":"{discovery_issuer}/userinfo""#)
                                } else {
                                    String::new()
                                };
                                json(format!(
                                    r#"{{
                                "issuer":"{claimed_issuer}",
                                "authorization_endpoint":"{authorization}",
                                "token_endpoint":"{discovery_issuer}/token",
                                "jwks_uri":"{discovery_issuer}/keys"{userinfo_field},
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
                    "/realms/fixture/userinfo",
                    get(move || async move {
                        match expected_userinfo.lock().unwrap().take() {
                            Some((StatusCode::OK, body)) => json(body),
                            Some((status, body)) => (status, body).into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }),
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
                userinfo,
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
            self.prepare_with_standard_claims(attempt, variant, |claims| claims)
        }

        fn prepare_with_standard_claims(
            &self,
            attempt: &LoginAttempt,
            variant: Token,
            customize: impl FnOnce(
                StandardClaims<openidconnect::core::CoreGenderClaim>,
            ) -> StandardClaims<openidconnect::core::CoreGenderClaim>,
        ) -> String {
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
            let standard = customize(StandardClaims::new(SubjectIdentifier::new(
                subject.to_owned(),
            )));
            let claims = CoreIdTokenClaims::new(
                IssuerUrl::new(issuer).unwrap(),
                vec![Audience::new(audience.to_owned())],
                now + chrono::Duration::seconds(expiry_seconds),
                now - chrono::Duration::seconds(90),
                standard,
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
        // The Google Workspace domain of an ID token, and when Google's word on an email holds.
        let token = |claims: &str| {
            let part = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
            format!("{}.{}.signature", part("{}"), part(claims))
        };
        assert_eq!(
            hosted_domain(&token(r#"{"sub":"1","hd":"Acme.Example"}"#)).as_deref(),
            Some("acme.example")
        );
        assert_eq!(hosted_domain(&token(r#"{"sub":"1"}"#)), None);
        assert_eq!(hosted_domain(&token(r#"{"sub":"1","hd":7}"#)), None);
        assert_eq!(hosted_domain("not a token"), None);
        assert!(google_runs_mailbox("pat@gmail.com", None));
        assert!(google_runs_mailbox(
            "pat@Acme.Example",
            Some("acme.example")
        ));
        assert!(!google_runs_mailbox("pat@acme.example", None));
        assert!(!google_runs_mailbox(
            "pat@acme.example",
            Some("other.example")
        ));
        assert!(!google_runs_mailbox("pat@gmail.com.acme.example", None));
        // An issuer somebody typed into the app is not read at an address that is not public.
        let fixture = Fixture::start(Discovery::Valid).await;
        assert!(
            Provider::discover_public(fixture.config(Some(ACR)))
                .await
                .is_err()
        );
        let provider = Provider::discover(fixture.config(Some(ACR))).await.unwrap();
        let attempt = provider.begin();
        let query = attempt
            .authorization_url
            .query_pairs()
            .collect::<BTreeMap<_, _>>();
        assert_eq!(query["scope"], "openid profile email");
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

    #[tokio::test]
    async fn resolves_display_name_from_name_then_username_then_email_and_userinfo() {
        let fixture = Fixture::start(Discovery::ValidWithUserInfo).await;
        let provider = Provider::discover(fixture.config(None)).await.unwrap();

        // 1. Full name claim wins over preferred_username and email (and skips userinfo).
        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            let mut localized = LocalizedClaim::new();
            localized.insert(None, EndUserName::new("  Priya Shah  ".to_owned()));
            claims
                .set_name(Some(localized))
                .set_preferred_username(Some(EndUserUsername::new("pshah".to_owned())))
                .set_email(Some(EndUserEmail::new("priya@example.invalid".to_owned())))
                .set_email_verified(Some(true))
        });
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("Priya Shah"));
        assert_eq!(identity.email.as_deref(), Some("priya@example.invalid"));

        // 2. Missing name falls back to preferred_username over email.
        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            claims
                .set_preferred_username(Some(EndUserUsername::new("ilker".to_owned())))
                .set_email(Some(EndUserEmail::new("ilker@example.invalid".to_owned())))
                .set_email_verified(Some(true))
        });
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("ilker"));
        assert_eq!(identity.email.as_deref(), Some("ilker@example.invalid"));

        // 3. Blank or control-character name and blank username fall back to verified email.
        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            let mut bad_name = LocalizedClaim::new();
            bad_name.insert(None, EndUserName::new("bad\nname".to_owned()));
            claims
                .set_name(Some(bad_name))
                .set_preferred_username(Some(EndUserUsername::new("   ".to_owned())))
                .set_email(Some(EndUserEmail::new("only@example.invalid".to_owned())))
                .set_email_verified(Some(true))
        });
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(
            identity.display_name.as_deref(),
            Some("only@example.invalid")
        );
        assert_eq!(identity.email.as_deref(), Some("only@example.invalid"));

        // 4. Localized given_name + family_name compose when name is absent.
        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            let mut given = LocalizedClaim::new();
            given.insert(
                Some(LanguageTag::new("en".to_owned())),
                EndUserGivenName::new("Marco".to_owned()),
            );
            let mut family = LocalizedClaim::new();
            family.insert(
                Some(LanguageTag::new("en".to_owned())),
                EndUserFamilyName::new("Alvarez".to_owned()),
            );
            claims
                .set_given_name(Some(given))
                .set_family_name(Some(family))
                .set_preferred_username(Some(EndUserUsername::new("malvarez".to_owned())))
        });
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("Marco Alvarez"));
        assert_eq!(identity.email, None);

        // 5. When ID token omits name, UserInfo supplies name/username/verified email.
        let attempt = provider.begin();
        let state = fixture.prepare(&attempt, Token::MissingAcr);
        *fixture.userinfo.lock().unwrap() = Some((
            StatusCode::OK,
            r#"{"sub":"immutable-subject","preferred_username":"from-userinfo","email":"ui@example.invalid","email_verified":true}"#
                .to_owned(),
        ));
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("from-userinfo"));
        assert_eq!(identity.email.as_deref(), Some("ui@example.invalid"));

        // 6. UserInfo failure never breaks sign-in; ID token fallback still applies and invalid emails are rejected.
        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            claims
                .set_preferred_username(Some(EndUserUsername::new("fallback-user".to_owned())))
                .set_email(Some(EndUserEmail::new("not-an-email".to_owned())))
                .set_email_verified(Some(true))
        });
        *fixture.userinfo.lock().unwrap() =
            Some((StatusCode::INTERNAL_SERVER_ERROR, "unavailable".to_owned()));
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("fallback-user"));
        assert_eq!(identity.email, None);
    }

    #[tokio::test]
    async fn email_claims_require_email_verified_true_and_invalid_id_token_email_falls_back_to_userinfo()
     {
        let fixture = Fixture::start(Discovery::ValidWithUserInfo).await;
        let provider = Provider::discover(fixture.config(None)).await.unwrap();

        // 1. Verified email (email_verified: true) populates both display_name fallback and email.
        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            claims
                .set_email(Some(EndUserEmail::new(
                    "  verified@example.invalid  ".to_owned(),
                )))
                .set_email_verified(Some(true))
        });
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(
            identity.display_name.as_deref(),
            Some("verified@example.invalid")
        );
        assert_eq!(identity.email.as_deref(), Some("verified@example.invalid"));

        // 2. Explicitly unverified email (email_verified: false) is ignored for both name and contact_email.
        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            claims
                .set_preferred_username(Some(EndUserUsername::new("corp-user".to_owned())))
                .set_email(Some(EndUserEmail::new(
                    "unverified@example.invalid".to_owned(),
                )))
                .set_email_verified(Some(false))
        });
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("corp-user"));
        assert_eq!(identity.email, None);

        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            claims
                .set_email(Some(EndUserEmail::new(
                    "unverified@example.invalid".to_owned(),
                )))
                .set_email_verified(Some(false))
        });
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name, None);
        assert_eq!(identity.email, None);

        // 3. Missing email_verified claim also ignores email for both name and contact_email.
        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            claims
                .set_preferred_username(Some(EndUserUsername::new("corp-user".to_owned())))
                .set_email(Some(EndUserEmail::new(
                    "missing-flag@example.invalid".to_owned(),
                )))
        });
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("corp-user"));
        assert_eq!(identity.email, None);

        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            claims.set_email(Some(EndUserEmail::new(
                "missing-flag@example.invalid".to_owned(),
            )))
        });
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name, None);
        assert_eq!(identity.email, None);

        // 4. UserInfo email also requires email_verified: true.
        let attempt = provider.begin();
        let state = fixture.prepare(&attempt, Token::MissingAcr);
        *fixture.userinfo.lock().unwrap() = Some((
            StatusCode::OK,
            r#"{"sub":"immutable-subject","preferred_username":"from-ui","email":"ui-unverified@example.invalid","email_verified":false}"#
                .to_owned(),
        ));
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("from-ui"));
        assert_eq!(identity.email, None);

        let attempt = provider.begin();
        let state = fixture.prepare(&attempt, Token::MissingAcr);
        *fixture.userinfo.lock().unwrap() = Some((
            StatusCode::OK,
            r#"{"sub":"immutable-subject","email":"ui-missing-flag@example.invalid"}"#.to_owned(),
        ));
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(identity.display_name, None);
        assert_eq!(identity.email, None);

        // 5. A malformed ID-token email must not shadow a valid verified UserInfo email.
        let attempt = provider.begin();
        let state = fixture.prepare_with_standard_claims(&attempt, Token::MissingAcr, |claims| {
            claims
                .set_email(Some(EndUserEmail::new("bad\nemail".to_owned())))
                .set_email_verified(Some(true))
        });
        *fixture.userinfo.lock().unwrap() = Some((
            StatusCode::OK,
            r#"{"sub":"immutable-subject","email":"alice@example.invalid","email_verified":true}"#
                .to_owned(),
        ));
        let identity = provider
            .complete("fixture-code".to_owned(), &state, attempt.pending)
            .await
            .unwrap();
        assert_eq!(
            identity.display_name.as_deref(),
            Some("alice@example.invalid")
        );
        assert_eq!(identity.email.as_deref(), Some("alice@example.invalid"));
    }
}
