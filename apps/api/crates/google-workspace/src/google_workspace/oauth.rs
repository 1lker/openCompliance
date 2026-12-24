//! Server-side OAuth for Directory collection. With the server encryption secret set up, consent
//! asks for offline access and Google returns a refresh token that the server stores sealed, so
//! later collections run without a browser. Without it, consent stays online and yields one
//! collection.

use std::{collections::BTreeSet, fmt, future::Future, pin::Pin};

use oauth2::{
    AsyncHttpClient, AuthType, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    EndpointNotSet, EndpointSet, HttpRequest, HttpResponse, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, RequestTokenError, Scope as OAuthScope, TokenResponse, TokenUrl,
    basic::{BasicClient, BasicErrorResponseType, BasicTokenType},
};
use url::Url;

use super::{
    AccountObservation, Directory, EssentialEightReading, MAX_TOKEN_LENGTH, REQUEST_TIMEOUT,
    Reading, SCOPES, Scope, SourceError, admins, signed_in_apps,
};

const AUTHORIZATION: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN: &str = "https://oauth2.googleapis.com/token";
const REVOKE: &str = "https://oauth2.googleapis.com/revoke";
/// Well-formed placeholders: Google validates the client before it looks at the grant.
const PLACEHOLDER_CODE: &str = "open-compliance-client-check";
const PLACEHOLDER_VERIFIER: &str = "open-compliance-client-check-open-compliance-client-check";

type Client = BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Exchange,
    Scope,
    Token,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "invalid Google OAuth configuration",
            Self::Exchange => "Google OAuth exchange failed",
            Self::Scope => "unexpected Google OAuth grant scope",
            Self::Token => "invalid Google OAuth bearer grant",
        })
    }
}
impl std::error::Error for Error {}

/// Why a stored refresh token gave no access token.
#[derive(Debug, PartialEq, Eq)]
pub enum RefreshError {
    /// Google refused the token: it was revoked or expired.
    Refused,
    Unavailable,
    /// Google returned a `2xx` token response larger than the deployment limit allows.
    ResponseTooLarge,
}

/// What Google's token endpoint says about the configured client credentials.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientStatus {
    Accepted,
    Rejected,
    Unexpected,
    Unreachable,
}

pub struct OAuth {
    client: Client,
    revoke: Url,
}

impl OAuth {
    pub fn new(client_id: &str, redirect_uri: &str) -> Result<Self, Error> {
        let redirect =
            RedirectUrl::new(redirect_uri.to_owned()).map_err(|_| Error::Configuration)?;
        let url = redirect.url();
        let loopback = match url.host() {
            Some(url::Host::Domain("localhost")) => true,
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if client_id.trim().is_empty()
            || url.host().is_none()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || !(url.scheme() == "https" || url.scheme() == "http" && loopback)
        {
            return Err(Error::Configuration);
        }
        let client = BasicClient::new(ClientId::new(client_id.to_owned()))
            .set_auth_uri(
                AuthUrl::new(AUTHORIZATION.to_owned()).expect("valid Google authorization URL"),
            )
            .set_token_uri(TokenUrl::new(TOKEN.to_owned()).expect("valid Google token URL"))
            .set_auth_type(AuthType::RequestBody)
            .set_redirect_uri(redirect);
        Ok(Self {
            client,
            revoke: Url::parse(REVOKE).expect("valid Google revocation URL"),
        })
    }

    /// The same client with token and revocation endpoints elsewhere, such as a synthetic
    /// Google in tests.
    pub fn with_endpoints(mut self, token: &str, revoke: &str) -> Result<Self, Error> {
        self.client = self
            .client
            .set_token_uri(TokenUrl::new(token.to_owned()).map_err(|_| Error::Configuration)?);
        self.revoke = Url::parse(revoke).map_err(|_| Error::Configuration)?;
        Ok(self)
    }

    /// Caller binds the random state and verifier to the session and consumes them once.
    /// `offline` asks Google for a refresh token, with a fresh consent so one is returned.
    /// `suggest_vendors` also asks for the optional scope of [`signed_in_apps`]. It is not one of
    /// [`SCOPES`], so nobody who leaves it off is asked for it.
    pub fn authorization_url(
        &self,
        state: CsrfToken,
        challenge: PkceCodeChallenge,
        offline: bool,
        suggest_vendors: bool,
    ) -> Result<Url, Error> {
        if state.secret().is_empty() || challenge.method().as_str() != "S256" {
            return Err(Error::Configuration);
        }
        let mut request = self
            .client
            .authorize_url(|| state)
            .add_scopes(
                SCOPES
                    .into_iter()
                    .chain(suggest_vendors.then_some(signed_in_apps::SCOPE))
                    .map(|scope| OAuthScope::new(scope.to_owned())),
            )
            .set_pkce_challenge(challenge);
        request = if offline {
            request
                .add_extra_param("access_type", "offline")
                .add_extra_param("prompt", "consent")
        } else {
            request.add_extra_param("access_type", "online")
        };
        Ok(request.url().0)
    }

    fn http() -> Result<BoundedOAuthHttp, Error> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| Error::Configuration)?;
        Ok(BoundedOAuthHttp { client })
    }

    /// Redeems a placeholder code to learn whether Google recognises the client ID and secret.
    /// A recognised client answers `invalid_grant`; a wrong ID or secret answers `invalid_client`.
    pub async fn check_client(&self, secret: &ClientSecret) -> ClientStatus {
        let Ok(http) = Self::http() else {
            return ClientStatus::Unreachable;
        };
        let result = self
            .client
            .clone()
            .set_client_secret(secret.clone())
            .exchange_code(AuthorizationCode::new(PLACEHOLDER_CODE.to_owned()))
            .set_pkce_verifier(PkceCodeVerifier::new(PLACEHOLDER_VERIFIER.to_owned()))
            .request_async(&http)
            .await;
        match result {
            Err(RequestTokenError::ServerResponse(response)) => match response.error() {
                BasicErrorResponseType::InvalidGrant => ClientStatus::Accepted,
                BasicErrorResponseType::InvalidClient
                | BasicErrorResponseType::UnauthorizedClient => ClientStatus::Rejected,
                _ => ClientStatus::Unexpected,
            },
            Err(RequestTokenError::Request(_)) => ClientStatus::Unreachable,
            Err(_) | Ok(_) => ClientStatus::Unexpected,
        }
    }

    pub async fn exchange(
        &self,
        code: AuthorizationCode,
        verifier: PkceCodeVerifier,
        secret: &ClientSecret,
    ) -> Result<Grant, Error> {
        let http = Self::http()?;
        if code.secret().is_empty() || secret.secret().is_empty() {
            return Err(Error::Configuration);
        }
        let response = self
            .client
            .clone()
            .set_client_secret(secret.clone())
            .exchange_code(code)
            .set_pkce_verifier(verifier)
            .request_async(&http)
            .await
            .map_err(|_| Error::Exchange)?;
        let scopes = granted_scopes(response.scopes().map(Vec::as_slice))?;
        if response.token_type() != &BasicTokenType::Bearer
            || !well_formed(response.access_token().secret())
            || response
                .refresh_token()
                .is_some_and(|token| !well_formed(token.secret()))
        {
            return Err(Error::Token);
        }
        Ok(Grant {
            access: DirectoryGrant(response.access_token().clone()),
            refresh: response.refresh_token().cloned().map(RefreshToken),
            scopes,
        })
    }

    /// A fresh access token for a stored refresh token, with the scopes it still carries.
    pub async fn refresh(
        &self,
        token: &RefreshToken,
        secret: &ClientSecret,
    ) -> Result<(DirectoryGrant, Vec<String>), RefreshError> {
        let http = Self::http().map_err(|_| RefreshError::Unavailable)?;
        let response = self
            .client
            .clone()
            .set_client_secret(secret.clone())
            .exchange_refresh_token(&token.0)
            .request_async(&http)
            .await
            .map_err(|error| match error {
                RequestTokenError::ServerResponse(response)
                    if matches!(
                        response.error(),
                        BasicErrorResponseType::InvalidGrant
                            | BasicErrorResponseType::UnauthorizedClient
                    ) =>
                {
                    RefreshError::Refused
                }
                RequestTokenError::Request(OAuthTransportError::ResponseTooLarge) => {
                    RefreshError::ResponseTooLarge
                }
                _ => RefreshError::Unavailable,
            })?;
        if response.token_type() != &BasicTokenType::Bearer
            || !well_formed(response.access_token().secret())
        {
            return Err(RefreshError::Unavailable);
        }
        // A refresh response that names no scopes carries the scopes of the original grant.
        let scopes = match response.scopes() {
            None => None,
            Some(scopes) => Some(
                granted_scopes(Some(scopes.as_slice())).map_err(|_| RefreshError::Unavailable)?,
            ),
        };
        Ok((
            DirectoryGrant(response.access_token().clone()),
            scopes.unwrap_or_default(),
        ))
    }

    /// Revokes the token at Google. A token Google no longer knows is already revoked.
    pub async fn revoke(&self, token: &RefreshToken) -> Result<(), RefreshError> {
        let http = Self::http().map_err(|_| RefreshError::Unavailable)?;
        let response = http
            .client
            .post(self.revoke.clone())
            .form(&[("token", token.0.secret())])
            .send()
            .await
            .map_err(|_| RefreshError::Unavailable)?;
        match response.status().as_u16() {
            200 => Ok(()),
            400 => Err(RefreshError::Refused),
            _ => Err(RefreshError::Unavailable),
        }
    }
}

#[derive(Debug)]
enum OAuthTransportError {
    ResponseTooLarge,
    Transport,
}

impl fmt::Display for OAuthTransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
            }
            Self::Transport => "Google OAuth HTTP request failed",
        })
    }
}

impl std::error::Error for OAuthTransportError {}

struct BoundedOAuthHttp {
    client: reqwest::Client,
}

impl BoundedOAuthHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, OAuthTransportError> {
        let request =
            reqwest::Request::try_from(request).map_err(|_| OAuthTransportError::Transport)?;
        let response = self
            .client
            .execute(request)
            .await
            .map_err(|_| OAuthTransportError::Transport)?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = match open_compliance_core::connector_response_limit::read_response_status_first(
            response,
            None,
            None,
            |_| true,
        )
        .await
        {
            Ok(open_compliance_core::connector_response_limit::CheckedResponseBody::Success(
                body,
            )) => body,
            Ok(open_compliance_core::connector_response_limit::CheckedResponseBody::Error {
                body,
                ..
            }) => body.unwrap_or_default(),
            Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                return Err(OAuthTransportError::ResponseTooLarge);
            }
            Err(
                open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                | open_compliance_core::connector_response_limit::BodyReadError::Transport,
            ) => return Err(OAuthTransportError::Transport),
        };
        let mut bounded = HttpResponse::new(body);
        *bounded.status_mut() = status;
        *bounded.headers_mut() = headers;
        Ok(bounded)
    }
}

impl<'a> AsyncHttpClient<'a> for BoundedOAuthHttp {
    type Error = OAuthTransportError;
    type Future =
        Pin<Box<dyn Future<Output = Result<HttpResponse, OAuthTransportError>> + Send + 'a>>;

    fn call(&'a self, request: HttpRequest) -> Self::Future {
        Box::pin(self.send(request))
    }
}

/// The scopes Google granted: a non-empty part of [`SCOPES`] and the optional one. An administrator may leave a scope
/// out at consent; a scope Open Compliance did not ask for refuses the grant.
fn granted_scopes(scopes: Option<&[OAuthScope]>) -> Result<Vec<String>, Error> {
    let scopes = scopes.ok_or(Error::Scope)?;
    let mut granted: Vec<String> = scopes.iter().map(|scope| scope.to_string()).collect();
    granted.sort_unstable();
    granted.dedup();
    if granted.is_empty()
        || granted
            .iter()
            .any(|scope| !SCOPES.contains(&scope.as_str()) && scope != signed_in_apps::SCOPE)
    {
        return Err(Error::Scope);
    }
    Ok(granted)
}

fn well_formed(token: &str) -> bool {
    let base = token.trim_end_matches('=');
    token.len() <= MAX_TOKEN_LENGTH
        && !base.is_empty()
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

/// What one consent returned: an access token, the refresh token when offline access was asked
/// for, and the scopes the administrator granted.
pub struct Grant {
    pub access: DirectoryGrant,
    pub refresh: Option<RefreshToken>,
    pub scopes: Vec<String>,
}

impl fmt::Debug for Grant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Grant")
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

/// A refresh token. Its value leaves this type only to be sealed or sent to Google.
pub struct RefreshToken(oauth2::RefreshToken);

impl fmt::Debug for RefreshToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RefreshToken(..)")
    }
}

impl RefreshToken {
    /// A token opened from its sealed form; `None` when it is not a well-formed token.
    pub fn from_opened(value: &[u8]) -> Option<Self> {
        let value = std::str::from_utf8(value).ok()?;
        well_formed(value).then(|| Self(oauth2::RefreshToken::new(value.to_owned())))
    }

    /// The bytes to seal. Callers never log, return or store them in clear.
    pub fn sealable(&self) -> &[u8] {
        self.0.secret().as_bytes()
    }
}

/// The grant exposes only its intended collection operations.
pub struct DirectoryGrant(oauth2::AccessToken);

impl fmt::Debug for DirectoryGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DirectoryGrant(..)")
    }
}

impl DirectoryGrant {
    /// Read only the directory user listing for an access review.
    pub async fn review_users(
        self,
        directory: &Directory,
        customer: &str,
    ) -> Result<Vec<super::users::User>, SourceError> {
        if !super::valid_customer(customer) {
            return Err(SourceError::Configuration);
        }
        let auth = super::bearer(self.0.secret())?;
        directory
            .list_users(
                customer,
                &auth,
                tokio::time::Instant::now() + super::COLLECTION_TIMEOUT,
            )
            .await
    }

    /// Read only the directory user listing for the people list.
    pub async fn people(
        self,
        directory: &Directory,
        customer: &str,
    ) -> Result<Vec<super::users::Person>, SourceError> {
        if !super::valid_customer(customer) {
            return Err(SourceError::Configuration);
        }
        let auth = super::bearer(self.0.secret())?;
        directory
            .list_people(
                customer,
                &auth,
                tokio::time::Instant::now() + super::COLLECTION_TIMEOUT,
            )
            .await
    }

    pub async fn collect(
        self,
        directory: &Directory,
        scope: &Scope,
    ) -> Result<Vec<AccountObservation>, SourceError> {
        directory.collect(scope, self.0.secret()).await
    }

    /// The names of the apps people sign in to with Google, within `budget`. Needs the optional
    /// scope.
    pub async fn signed_in_apps(
        &self,
        directory: &Directory,
        budget: std::time::Duration,
    ) -> Result<BTreeSet<String>, SourceError> {
        let deadline = tokio::time::Instant::now() + budget;
        tokio::time::timeout_at(
            deadline,
            directory.list_signed_in_apps(self.0.secret(), deadline),
        )
        .await
        .map_err(|_| SourceError::Unavailable)?
    }

    /// The administrator collection, full user/policy reading, Essential Eight Chrome/device
    /// reading, and system-defined security alert policies under the same access token. Also
    /// resolves any distinct Chrome Policy API sub-namespaces named in operator-configured
    /// `extra_policy_schemas`.
    pub async fn collect_all_with_policy_schemas(
        &self,
        directory: &Directory,
        customer_id: &str,
        expected: &[String],
        granted: &[String],
        extra_policy_schemas: &[String],
    ) -> (
        admins::Collection,
        Reading,
        EssentialEightReading,
        super::system_alerts::SystemAlertsReading,
    ) {
        super::refusals::begin_collection();
        let collection = directory
            .collect_admins(customer_id, expected, granted, self.0.secret())
            .await;
        let reading = directory.read(customer_id, granted, self.0.secret()).await;
        let essential_eight = directory
            .read_essential_eight_with_policy_schemas(
                customer_id,
                granted,
                self.0.secret(),
                extra_policy_schemas,
            )
            .await;
        let system_alerts = directory
            .read_system_alert_policies(customer_id, granted, self.0.secret())
            .await;
        (collection, reading, essential_eight, system_alerts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;

    const REDIRECT: &str = "https://example.test/google/callback?endpoint=one";
    const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

    #[test]
    fn authorization_binds_exact_redirect_state_scope_and_s256() {
        let oauth = OAuth::new("fixture-client", REDIRECT).unwrap();
        assert_eq!(oauth.client.token_uri().as_str(), TOKEN);
        let verifier = PkceCodeVerifier::new(VERIFIER.to_owned());
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        let expected = challenge.as_str().to_owned();
        let scopes = SCOPES.join(" ");
        for (offline, suggest_vendors) in [(false, false), (true, false), (true, true)] {
            let scopes = if suggest_vendors {
                format!("{scopes} {}", signed_in_apps::SCOPE)
            } else {
                scopes.clone()
            };
            let url = oauth
                .authorization_url(
                    CsrfToken::new("fixture-state".into()),
                    PkceCodeChallenge::from_code_verifier_sha256(&verifier),
                    offline,
                    suggest_vendors,
                )
                .unwrap();
            assert_eq!(url.as_str().split('?').next().unwrap(), AUTHORIZATION);
            let params: HashMap<_, _> = url.query_pairs().collect();
            assert_eq!(params.len(), if offline { 9 } else { 8 });
            for (key, value) in [
                ("client_id", "fixture-client"),
                ("redirect_uri", REDIRECT),
                ("response_type", "code"),
                ("access_type", if offline { "offline" } else { "online" }),
                ("scope", scopes.as_str()),
                ("state", "fixture-state"),
                ("code_challenge_method", "S256"),
                ("code_challenge", &expected),
            ] {
                assert_eq!(params[key], value);
            }
            assert_eq!(
                params.get("prompt").map(|p| p.as_ref()),
                offline.then_some("consent")
            );
        }
        // Exactly the documented read-only scopes, nothing broader.
        assert_eq!(
            SCOPES,
            [
                "https://www.googleapis.com/auth/admin.directory.user.readonly",
                "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly",
                "https://www.googleapis.com/auth/admin.directory.group.member.readonly",
                "https://www.googleapis.com/auth/cloud-identity.policies.readonly",
                "https://www.googleapis.com/auth/admin.directory.orgunit.readonly",
                "https://www.googleapis.com/auth/chrome.management.policy.readonly",
                "https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly",
                "https://www.googleapis.com/auth/admin.directory.device.mobile.readonly",
                "https://www.googleapis.com/auth/chrome.management.reports.readonly",
            ]
        );
        drop(challenge);
    }
}
