//! Server-side OAuth for one online Directory collection.

use std::fmt;

use oauth2::{
    AuthType, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointNotSet,
    EndpointSet, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RequestTokenError,
    Scope as OAuthScope, TokenResponse, TokenUrl,
    basic::{BasicClient, BasicErrorResponseType, BasicTokenType},
};
use url::Url;

use super::{
    AccountObservation, Directory, MAX_TOKEN_LENGTH, READ_SCOPE, REQUEST_TIMEOUT, Scope,
    SourceError,
};

const AUTHORIZATION: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN: &str = "https://oauth2.googleapis.com/token";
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
        Ok(Self { client })
    }

    /// Caller binds the random state and verifier to the session and consumes them once.
    pub fn authorization_url(
        &self,
        state: CsrfToken,
        challenge: PkceCodeChallenge,
    ) -> Result<Url, Error> {
        if state.secret().is_empty() || challenge.method().as_str() != "S256" {
            return Err(Error::Configuration);
        }
        Ok(self
            .client
            .authorize_url(|| state)
            .add_scope(OAuthScope::new(READ_SCOPE.to_owned()))
            .add_extra_param("access_type", "online")
            .set_pkce_challenge(challenge)
            .url()
            .0)
    }

    /// Redeems a placeholder code to learn whether Google recognises the client ID and secret.
    /// A recognised client answers `invalid_grant`; a wrong ID or secret answers `invalid_client`.
    pub async fn check_client(&self, secret: &ClientSecret) -> ClientStatus {
        let Ok(http) = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
        else {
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
    ) -> Result<DirectoryGrant, Error> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| Error::Configuration)?;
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
        if !response
            .scopes()
            .is_some_and(|s| s.len() == 1 && s[0].as_str() == READ_SCOPE)
        {
            return Err(Error::Scope);
        }
        let token = response.access_token().secret();
        let base = token.trim_end_matches('=');
        if response.token_type() != &BasicTokenType::Bearer
            || token.len() > MAX_TOKEN_LENGTH
            || base.is_empty()
            || !base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        {
            return Err(Error::Token);
        }
        Ok(DirectoryGrant(response.access_token().clone()))
    }
}

/// The grant exposes only its intended collection operation.
pub struct DirectoryGrant(oauth2::AccessToken);

impl DirectoryGrant {
    pub async fn collect(
        self,
        directory: &Directory,
        scope: &Scope,
    ) -> Result<Vec<AccountObservation>, SourceError> {
        directory.collect(scope, self.0.secret()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Form, Json, Router, http::StatusCode, routing::post};
    use serde_json::json;
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    const REDIRECT: &str = "https://example.test/google/callback?endpoint=one";
    const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

    #[test]
    fn authorization_binds_exact_redirect_state_scope_and_s256() {
        let oauth = OAuth::new("fixture-client", REDIRECT).unwrap();
        assert_eq!(oauth.client.token_uri().as_str(), TOKEN);
        let verifier = PkceCodeVerifier::new(VERIFIER.to_owned());
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        let expected = challenge.as_str().to_owned();
        let url = oauth
            .authorization_url(CsrfToken::new("fixture-state".into()), challenge)
            .unwrap();
        assert_eq!(url.as_str().split('?').next().unwrap(), AUTHORIZATION);
        let params: HashMap<_, _> = url.query_pairs().collect();
        assert_eq!(params.len(), 8);
        for (key, value) in [
            ("client_id", "fixture-client"),
            ("redirect_uri", REDIRECT),
            ("response_type", "code"),
            ("access_type", "online"),
            ("scope", READ_SCOPE),
            ("state", "fixture-state"),
            ("code_challenge_method", "S256"),
            ("code_challenge", &expected),
        ] {
            assert_eq!(params[key], value);
        }
    }

    #[tokio::test]
    async fn exchange_checks_form_and_rejects_unusable_grants() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let app = Router::new().route("/token", post(async |Form(form): Form<HashMap<String,String>>| {
            assert_eq!(form.len(), 6);
            assert_eq!(form["grant_type"], "authorization_code");
            assert_eq!(form["client_id"], "fixture-client");
            assert_eq!(form["client_secret"], "fixture-secret");
            assert_eq!(form["code_verifier"], VERIFIER);
            assert_eq!(form["redirect_uri"], REDIRECT);
            let mut grant = json!({"access_token":"fixture-token", "token_type":"Bearer", "scope":READ_SCOPE});
            match form["code"].as_str() {
                "valid" => (),
                "excess" => grant["scope"] = json!(format!("{READ_SCOPE} email")),
                "unreported" => { grant.as_object_mut().unwrap().remove("scope"); },
                "absent" => { grant.as_object_mut().unwrap().remove("access_token"); },
                "malformed" => grant["access_token"] = json!("x=leak"),
                "empty" => grant["access_token"] = json!(""),
                "wrong-kind" => grant["token_type"] = json!("mac"),
                _ => panic!("unknown fixture"),
            }
            Json(grant)
        }));
        tokio::spawn(axum::serve(listener, app).into_future());
        let mut oauth = OAuth::new("fixture-client", REDIRECT).unwrap();
        oauth.client = oauth.client.set_token_uri(TokenUrl::new(endpoint).unwrap());
        for (code, error) in [
            ("valid", None),
            ("excess", Some(Error::Scope)),
            ("unreported", Some(Error::Scope)),
            ("absent", Some(Error::Exchange)),
            ("malformed", Some(Error::Token)),
            ("empty", Some(Error::Token)),
            ("wrong-kind", Some(Error::Token)),
        ] {
            let result = oauth
                .exchange(
                    AuthorizationCode::new(code.to_owned()),
                    PkceCodeVerifier::new(VERIFIER.to_owned()),
                    &ClientSecret::new("fixture-secret".into()),
                )
                .await;
            assert_eq!(result.err(), error, "{code}");
        }
    }

    #[tokio::test]
    async fn check_client_tells_a_recognised_client_from_a_rejected_one() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let app = Router::new().route(
            "/token",
            post(async |Form(form): Form<HashMap<String, String>>| {
                assert_eq!(form["grant_type"], "authorization_code");
                assert_eq!(form["client_id"], "fixture-client");
                match form["client_secret"].as_str() {
                    "accepted" => (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "invalid_grant"})),
                    ),
                    "rejected" => (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error": "invalid_client"})),
                    ),
                    "unauthorized" => (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "unauthorized_client"})),
                    ),
                    _ => (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "invalid_request"})),
                    ),
                }
            }),
        );
        tokio::spawn(axum::serve(listener, app).into_future());
        let mut oauth = OAuth::new("fixture-client", REDIRECT).unwrap();
        oauth.client = oauth.client.set_token_uri(TokenUrl::new(endpoint).unwrap());
        for (secret, expected) in [
            ("accepted", ClientStatus::Accepted),
            ("rejected", ClientStatus::Rejected),
            ("unauthorized", ClientStatus::Rejected),
            ("other", ClientStatus::Unexpected),
        ] {
            let status = oauth.check_client(&ClientSecret::new(secret.into())).await;
            assert_eq!(status, expected, "{secret}");
        }

        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unreachable = format!("http://{}/token", closed.local_addr().unwrap());
        drop(closed);
        oauth.client = oauth
            .client
            .set_token_uri(TokenUrl::new(unreachable).unwrap());
        let status = oauth
            .check_client(&ClientSecret::new("accepted".into()))
            .await;
        assert_eq!(status, ClientStatus::Unreachable);
    }
}
