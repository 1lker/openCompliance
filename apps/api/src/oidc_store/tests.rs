use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex as StdMutex},
};

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use openidconnect::{
    Audience, AuthenticationContextClass, AuthenticationMethodReference, EmptyAdditionalClaims,
    EndUserEmail, EndUserName, EndUserUsername, IssuerUrl, LocalizedClaim, Nonce,
    PkceCodeChallenge, PkceCodeVerifier, StandardClaims, SubjectIdentifier,
    core::{CoreHmacKey, CoreIdToken, CoreIdTokenClaims, CoreJwsSigningAlgorithm},
    url::{Url, form_urlencoded},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, types::Json};
use tower::ServiceExt;

use super::*;
use crate::oidc_provider::{Config, PendingLogin, Provider};

/// Serializes tests that share `OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL` with a
/// PostgreSQL advisory lock, which also holds when each test runs in its own process.
async fn purge_policy_turn() -> sqlx::PgConnection {
    let url = std::env::var("OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL").unwrap();
    crate::test_support::acquire_serialized_test_turn(&url, "purge-policy-database").await
}

const OIDC_POLICY_FINGERPRINT: [u8; 32] = [7; 32];
const OIDC_ORIGIN: &str = "http://127.0.0.1:3000";
const OIDC_REDIRECT: &str = "http://127.0.0.1:3000/api/oidc/callback";
pub(crate) const OIDC_CLIENT_ID: &str = "fixture-client";
pub(crate) const OIDC_CLIENT_SECRET: &str = "synthetic-client-secret-for-test-only";
const OIDC_ACR: &str = "fixture-high-assurance";

/// Insert a session and an access code for a member of a fixture workspace; each lives
/// for `lifetime`, a Postgres interval that may be negative.
async fn seed_credentials(
    pool: &PgPool,
    workspace: &str,
    member: &str,
    lifetime: &str,
) -> ([u8; 32], [u8; 32]) {
    let session = crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
    let code = crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(workspace)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role)
         VALUES ($1, $2, 'operator') ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(member)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, expires_at)
         VALUES ($1, $2, $3, statement_timestamp() + $4::text::interval)",
    )
    .bind(session.as_slice())
    .bind(workspace)
    .bind(member)
    .bind(lifetime)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_codes (digest, workspace_id, member_id, expires_at)
         VALUES ($1, $2, $3, statement_timestamp() + $4::text::interval)",
    )
    .bind(code.as_slice())
    .bind(workspace)
    .bind(member)
    .bind(lifetime)
    .execute(pool)
    .await
    .unwrap();
    (session, code)
}

async fn stored(pool: &PgPool, table: &str, digest: &[u8]) -> bool {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM {table} WHERE digest = $1)"
    )))
    .bind(digest)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB the test may switch to another sign-in mode"]
async fn starting_a_login_purges_expired_credentials_that_nothing_refers_to() {
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let generation = activate_policy(&pool, Some(&OIDC_POLICY_FINGERPRINT), false)
        .await
        .unwrap()
        .unwrap();
    let workspace = format!("purge-{}", crate::access::random_token().unwrap());
    let state = format!("state-{workspace}");
    let (live_session, live_code) = seed_credentials(&pool, &workspace, "holder", "1 hour").await;
    let (expired_session, expired_code) =
        seed_credentials(&pool, &workspace, "holder", "-1 minute").await;
    // A login that is replacing an expired session still names it.
    let (replaced_session, _) = seed_credentials(&pool, &workspace, "holder", "-1 minute").await;
    let Json(pending): Json<PendingLogin> = sqlx::query_scalar("SELECT $1::text::jsonb")
        .bind(format!(
            r#"{{"issuer":"https://issuer.example.invalid","state":"{state}","nonce":"purge-nonce","pkce_verifier":"purge-verifier"}}"#
        ))
        .fetch_one(&pool)
        .await
        .unwrap();

    start(
        &pool,
        &state,
        &[3; 32],
        &pending,
        StartContext {
            workspace: &workspace,
            generation,
            previous_session_digest: Some(&replaced_session),
            invitation_digest: None,
        },
    )
    .await
    .unwrap();

    assert!(stored(&pool, "sessions", &live_session).await);
    assert!(stored(&pool, "access_codes", &live_code).await);
    assert!(!stored(&pool, "sessions", &expired_session).await);
    assert!(!stored(&pool, "access_codes", &expired_code).await);
    assert!(stored(&pool, "sessions", &replaced_session).await);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn signing_in_with_an_access_code_purges_the_members_expired_credentials() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = format!("purge-{}", crate::access::random_token().unwrap());
    // Issuing a code replaces the member's unused codes, so the fixtures come after it.
    let code = crate::members::codes::issue_code(
        &pool,
        &workspace,
        "holder",
        crate::access::Role::Operator,
        None,
    )
    .await
    .unwrap();
    let (live_session, live_code) = seed_credentials(&pool, &workspace, "holder", "1 hour").await;
    let (expired_session, expired_code) =
        seed_credentials(&pool, &workspace, "holder", "-1 minute").await;
    let (other_session, other_code) =
        seed_credentials(&pool, &workspace, "other", "-1 minute").await;
    let origin = "http://127.0.0.1:3000";
    let router = crate::app(
        crate::AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: crate::access::AccessPolicy::new(origin, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );

    let response = router
        .oneshot(
            Request::post("/api/session")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, origin)
                .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    assert!(stored(&pool, "sessions", &live_session).await);
    assert!(stored(&pool, "access_codes", &live_code).await);
    assert!(!stored(&pool, "sessions", &expired_session).await);
    assert!(!stored(&pool, "access_codes", &expired_code).await);
    // Another member's expired credentials wait for that member's own sign-in.
    assert!(stored(&pool, "sessions", &other_session).await);
    assert!(stored(&pool, "access_codes", &other_code).await);
}

struct ExpectedTokenExchange {
    challenge: String,
    response: String,
}

#[derive(Default, Clone)]
pub(crate) struct IdpPersonClaims<'a> {
    pub(crate) name: Option<&'a str>,
    pub(crate) username: Option<&'a str>,
    pub(crate) email: Option<&'a str>,
    pub(crate) email_verified: Option<bool>,
    pub(crate) userinfo_json: Option<String>,
    /// The ID token's `amr` values; left out of the token when `None`.
    pub(crate) methods: Option<&'a [&'a str]>,
}

pub(crate) struct OidcIdpFixture {
    pub(crate) issuer: String,
    exchange: Arc<StdMutex<Option<ExpectedTokenExchange>>>,
    userinfo: Arc<StdMutex<Option<String>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for OidcIdpFixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl OidcIdpFixture {
    async fn start() -> Self {
        Self::start_for(OIDC_REDIRECT).await
    }

    /// An issuer whose client is registered with `redirect` as its redirect address.
    pub(crate) async fn start_for(redirect: &'static str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}/realms/fixture", listener.local_addr().unwrap());
        let discovery_issuer = issuer.clone();
        let exchange: Arc<StdMutex<Option<ExpectedTokenExchange>>> = Arc::new(StdMutex::new(None));
        let expected = exchange.clone();
        let userinfo: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
        let expected_userinfo = userinfo.clone();
        let app = Router::new()
            .route(
                "/realms/fixture/.well-known/openid-configuration",
                get(move || async move {
                    json_response(format!(
                        r#"{{
                            "issuer":"{discovery_issuer}",
                            "authorization_endpoint":"{discovery_issuer}/authorization",
                            "token_endpoint":"{discovery_issuer}/token",
                            "userinfo_endpoint":"{discovery_issuer}/userinfo",
                            "jwks_uri":"{discovery_issuer}/keys",
                            "response_types_supported":["code"],
                            "subject_types_supported":["public"],
                            "id_token_signing_alg_values_supported":["HS256"]
                        }}"#
                    ))
                }),
            )
            .route(
                "/realms/fixture/keys",
                get(|| async { json_response(r#"{"keys":[]}"#.to_owned()) }),
            )
            .route(
                "/realms/fixture/userinfo",
                get(move || async move {
                    match expected_userinfo.lock().unwrap().take() {
                        Some(body) => json_response(body),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }),
            )
            .route(
                "/realms/fixture/token",
                post(move |headers: HeaderMap, body: String| async move {
                    let Some(ExpectedTokenExchange {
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
                        || fields.get("redirect_uri").map(|value| value.as_ref()) != Some(redirect)
                        || fields.get("code").map(|value| value.as_ref()) != Some("fixture-code")
                        || !headers.contains_key(header::AUTHORIZATION)
                    {
                        return StatusCode::BAD_REQUEST.into_response();
                    }
                    json_response(response)
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            issuer,
            exchange,
            userinfo,
            server,
        }
    }

    fn config(&self) -> Config<'_> {
        Config {
            issuer: &self.issuer,
            client_id: OIDC_CLIENT_ID,
            client_secret: Some(OIDC_CLIENT_SECRET),
            redirect_uri: OIDC_REDIRECT,
            required_acr: Some(OIDC_ACR),
            allow_loopback_http: true,
        }
    }

    pub(crate) fn prepare(
        &self,
        challenge: &str,
        nonce: &str,
        subject: &str,
        person: &IdpPersonClaims<'_>,
    ) {
        let now = Utc::now();
        let mut standard = StandardClaims::new(SubjectIdentifier::new(subject.to_owned()));
        if let Some(name) = person.name {
            let mut localized = LocalizedClaim::new();
            localized.insert(None, EndUserName::new(name.to_owned()));
            standard = standard.set_name(Some(localized));
        }
        if let Some(username) = person.username {
            standard =
                standard.set_preferred_username(Some(EndUserUsername::new(username.to_owned())));
        }
        if let Some(email) = person.email {
            standard = standard.set_email(Some(EndUserEmail::new(email.to_owned())));
        }
        if let Some(verified) = person.email_verified {
            standard = standard.set_email_verified(Some(verified));
        }
        let claims = CoreIdTokenClaims::new(
            IssuerUrl::new(self.issuer.clone()).unwrap(),
            vec![Audience::new(OIDC_CLIENT_ID.to_owned())],
            now + chrono::Duration::seconds(300),
            now - chrono::Duration::seconds(90),
            standard,
            EmptyAdditionalClaims {},
        )
        .set_nonce(Some(Nonce::new(nonce.to_owned())))
        .set_auth_context_ref(Some(AuthenticationContextClass::new(OIDC_ACR.to_owned())))
        .set_auth_method_refs(person.methods.map(|methods| {
            methods
                .iter()
                .map(|method| AuthenticationMethodReference::new((*method).to_owned()))
                .collect()
        }));
        let token = CoreIdToken::new(
            claims,
            &CoreHmacKey::new(OIDC_CLIENT_SECRET.as_bytes().to_vec()),
            CoreJwsSigningAlgorithm::HmacSha256,
            None,
            None,
        )
        .unwrap();
        let response =
            format!(r#"{{"access_token":"synthetic","token_type":"Bearer","id_token":"{token}"}}"#);
        *self.exchange.lock().unwrap() = Some(ExpectedTokenExchange {
            challenge: challenge.to_owned(),
            response,
        });
        *self.userinfo.lock().unwrap() = person.userinfo_json.clone();
    }
}

fn json_response(body: String) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

struct OidcTestEnv {
    router: Router,
    pool: PgPool,
    fixture: OidcIdpFixture,
    workspace: String,
}

impl OidcTestEnv {
    async fn new(pool: PgPool) -> Self {
        Self::with_mode(pool, false).await
    }

    async fn with_mode(pool: PgPool, multi_workspace: bool) -> Self {
        let generation = activate_policy(&pool, Some(&OIDC_POLICY_FINGERPRINT), false)
            .await
            .unwrap()
            .unwrap();
        let fixture = OidcIdpFixture::start().await;
        let provider = Provider::discover(fixture.config()).await.unwrap();
        let mut access = crate::access::AccessPolicy::new(OIDC_ORIGIN, false, false).unwrap();
        access.multi_workspace = multi_workspace;
        access.oidc = Some(crate::access::OidcSessionPolicy {
            issuer: fixture.issuer.clone(),
            acr: OIDC_ACR.to_owned(),
            generation,
        });
        let router = crate::app(
            crate::AppState {
                pool: pool.clone(),
                evidence_store: None,
                access,
                oidc: Some(Arc::new(provider)),
                github: None,
            },
            Path::new("unused"),
        );
        Self {
            router,
            pool,
            fixture,
            workspace: format!("oidc-{}", &crate::access::random_token().unwrap()[..24]),
        }
    }

    async fn seed_member(&self, member_id: &str, role: crate::access::Role, subject: &str) {
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(&self.workspace)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role)
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(&self.workspace)
        .bind(member_id)
        .bind(role)
        .execute(&self.pool)
        .await
        .unwrap();
        let mut conn = self.pool.acquire().await.unwrap();
        link(
            &mut conn,
            &self.workspace,
            member_id,
            &self.fixture.issuer,
            subject,
        )
        .await
        .unwrap();
    }

    async fn run_callback(
        &self,
        subject: &str,
        return_to: Option<&str>,
        tampered_stored_return_to: Option<&str>,
    ) -> Response {
        self.run_callback_with_claims(
            subject,
            return_to,
            tampered_stored_return_to,
            &IdpPersonClaims::default(),
        )
        .await
    }

    async fn run_callback_with_claims(
        &self,
        subject: &str,
        return_to: Option<&str>,
        tampered_stored_return_to: Option<&str>,
        person: &IdpPersonClaims<'_>,
    ) -> Response {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("workspaceId", &self.workspace);
        if let Some(target) = return_to {
            form.append_pair("returnTo", target);
        }
        self.flow(form.finish(), subject, tampered_stored_return_to, person)
            .await
    }

    async fn start(&self, form: String) -> Response {
        self.router
            .clone()
            .oneshot(
                Request::post("/api/oidc/start")
                    .header(header::ORIGIN, OIDC_ORIGIN)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// Starts a sign-in with this form, has the provider answer for `subject`, and returns the
    /// callback's response.
    async fn flow(
        &self,
        form: String,
        subject: &str,
        tampered_stored_return_to: Option<&str>,
        person: &IdpPersonClaims<'_>,
    ) -> Response {
        let start_response = self.start(form).await;
        assert_eq!(start_response.status(), StatusCode::SEE_OTHER);

        let start_headers = start_response.headers();
        let auth_location = start_headers[header::LOCATION].to_str().unwrap();
        let authorization = Url::parse(auth_location).unwrap();
        let params: BTreeMap<_, _> = authorization.query_pairs().collect();
        let state = params["state"].to_string();
        let nonce = params["nonce"].to_string();
        let challenge = params["code_challenge"].to_string();
        let flow_cookie = start_headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|cookie| {
                let pair = cookie.split(';').next()?;
                pair.starts_with("oc_loopback_oidc_flow=")
                    .then(|| pair.to_owned())
            })
            .expect("OIDC start must set a flow cookie");

        if let Some(tampered) = tampered_stored_return_to {
            let digest: [u8; 32] = Sha256::digest(state.as_bytes()).into();
            let updated = sqlx::query(
                "UPDATE oidc_login_attempts
                 SET pending = jsonb_set(pending, '{return_to}', to_jsonb($2::text))
                 WHERE state_digest = $1",
            )
            .bind(digest.as_slice())
            .bind(tampered)
            .execute(&self.pool)
            .await
            .unwrap();
            assert_eq!(updated.rows_affected(), 1);
        }

        self.fixture.prepare(&challenge, &nonce, subject, person);
        let mut callback_query = form_urlencoded::Serializer::new(String::new());
        callback_query.append_pair("state", &state);
        callback_query.append_pair("code", "fixture-code");
        self.router
            .clone()
            .oneshot(
                Request::get(format!("/api/oidc/callback?{}", callback_query.finish()))
                    .header(header::COOKIE, flow_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn sign_in_with_claims(&self, subject: &str, person: &IdpPersonClaims<'_>) -> String {
        let response = self
            .run_callback_with_claims(subject, None, None, person)
            .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|cookie| {
                let pair = cookie.split(';').next()?;
                pair.starts_with("oc_loopback_session=")
                    .then(|| pair.to_owned())
            })
            .expect("OIDC callback must set a session cookie")
    }

    async fn api_json(&self, path: &str, cookie: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = if body.is_some() {
            Request::post(path)
                .header(header::ORIGIN, OIDC_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
        } else {
            Request::get(path)
        };
        request = request.header(header::COOKIE, cookie);
        let body = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
        let response = self
            .router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed)
    }

    async fn complete(
        &self,
        subject: &str,
        return_to: Option<&str>,
        tampered_stored_return_to: Option<&str>,
    ) -> String {
        let callback_response = self
            .run_callback(subject, return_to, tampered_stored_return_to)
            .await;
        assert_eq!(callback_response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            callback_response
                .headers()
                .get(header::REFERRER_POLICY)
                .and_then(|value| value.to_str().ok()),
            Some("no-referrer"),
            "/api/oidc/callback happy-path redirect must carry Referrer-Policy: no-referrer"
        );
        let cookies: Vec<&str> = callback_response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        let has_cookie = |prefix: &str| cookies.iter().any(|c| c.starts_with(prefix));
        assert!(has_cookie("oc_loopback_session="));
        assert!(has_cookie("oc_loopback_oidc_flow=;"));
        callback_response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB the test may switch to another sign-in mode"]
async fn oidc_callback_returns_to_validated_workspace_paths_and_falls_back_for_unsafe_ones() {
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let env = OidcTestEnv::new(pool).await;
    env.seed_member(
        "operator",
        crate::access::Role::Operator,
        "operator-subject",
    )
    .await;
    env.seed_member(
        "reviewer",
        crate::access::Role::Reviewer,
        "reviewer-subject",
    )
    .await;

    // Accepted same-origin workspace deep links survive the full OIDC round trip.
    for (subject, path) in [
        ("operator-subject", "/controls?control=ctrl-1"),
        ("operator-subject", "/evidence?check=chk-1&revision=rev-2"),
        (
            "reviewer-subject",
            "/audit-engagements?engagement=eng-1&item=item-1",
        ),
        ("reviewer-subject", "/controls?control=ctrl-1"),
    ] {
        let location = env.complete(subject, Some(path), None).await;
        assert_eq!(location, path, "{subject} {path}");
    }

    // Omitted and bare-root return paths preserve role start-screen defaults.
    for (subject, return_to, expected) in [
        ("operator-subject", None, "/"),
        ("operator-subject", Some("/"), "/"),
        ("reviewer-subject", None, "/my-work"),
        ("reviewer-subject", Some("/"), "/my-work"),
    ] {
        let location = env.complete(subject, return_to, None).await;
        assert_eq!(location, expected, "{subject} {return_to:?}");
    }

    // External, protocol-relative, malformed, and API return paths fall back to the start screen.
    for refused in [
        "https://evil.example/controls",
        "//evil.example/controls",
        "/\\evil.example/controls",
        "javascript:alert(1)",
        "/api/oidc/callback",
        "/controls/../api/oidc/callback",
        "/controls\r\nLocation: https://evil.example",
        "/?signIn=access_ended",
    ] {
        for (subject, expected) in [("operator-subject", "/"), ("reviewer-subject", "/my-work")] {
            let location = env.complete(subject, Some(refused), None).await;
            assert_eq!(location, expected, "{subject} {refused:?}");
        }
    }

    // Callback re-validates on return even if the stored pending state holds an unsafe address.
    for (subject, tampered, expected) in [
        ("operator-subject", "https://evil.example/tampered", "/"),
        ("reviewer-subject", "//evil.example/tampered", "/my-work"),
    ] {
        let location = env.complete(subject, None, Some(tampered)).await;
        assert_eq!(location, expected, "tampered {subject} {tampered:?}");
    }

    // One cancelled at the provider comes back without a code. It leads to the sign-in screen,
    // opens no session, and uses up the attempt and its cookie.
    let started = env.start(env.workspace_form()).await;
    let authorization = Url::parse(location(&started)).unwrap();
    let (_, state) = authorization
        .query_pairs()
        .find(|(name, _)| name == "state")
        .unwrap();
    let flow_cookie = started.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let digest: [u8; 32] = Sha256::digest(state.as_bytes()).into();
    let waiting = || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM oidc_login_attempts WHERE state_digest = $1)",
        )
        .bind(digest.as_slice())
        .fetch_one(&env.pool)
        .await
        .unwrap()
    };
    assert!(waiting().await);
    let cancelled = env
        .router
        .clone()
        .oneshot(
            Request::get(format!(
                "/api/oidc/callback?state={state}&error=access_denied"
            ))
            .header(header::COOKIE, flow_cookie)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(location(&cancelled), "/?signIn=not_finished");
    assert!(!starts_session(&cancelled));
    assert!(
        cancelled.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .starts_with("oc_loopback_oidc_flow=;")
    );
    assert!(!waiting().await);

    deployment_oidc_policy_supersedes_workspace_saml(&env).await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB the test may switch to another sign-in mode"]
async fn oidc_callback_access_ended_redirect_sets_no_referrer() {
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let env = OidcTestEnv::new(pool).await;
    env.seed_member(
        "operator",
        crate::access::Role::Operator,
        "operator-subject",
    )
    .await;
    env.seed_member(
        "ended-reviewer",
        crate::access::Role::Reviewer,
        "ended-reviewer-subject",
    )
    .await;
    sqlx::query(
        "INSERT INTO audit_engagements (
             workspace_id, id, title, period_from, period_until,
             created_by_member_id, completed_at, completed_by_member_id,
             request_id, request_digest
         )
         VALUES (
             $1, 'ended-engagement', 'Completed audit', DATE '2026-01-01', DATE '2026-02-01',
             'operator', statement_timestamp(), 'operator',
             'ended-engagement-req', $2
         )",
    )
    .bind(&env.workspace)
    .bind(&[9u8; 32][..])
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers (workspace_id, engagement_id, member_id)
         VALUES ($1, 'ended-engagement', 'ended-reviewer')",
    )
    .bind(&env.workspace)
    .execute(&env.pool)
    .await
    .unwrap();

    let response = env.run_callback("ended-reviewer-subject", None, None).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("/?signIn=access_ended"),
        "/api/oidc/callback must redirect an ended reviewer to access_ended"
    );
    assert_eq!(
        response
            .headers()
            .get(header::REFERRER_POLICY)
            .and_then(|value| value.to_str().ok()),
        Some("no-referrer"),
        "/api/oidc/callback access_ended redirect must carry Referrer-Policy: no-referrer"
    );
    let cookies: Vec<&str> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("oc_loopback_oidc_flow=;"))
    );
    assert!(
        !cookies
            .iter()
            .any(|c| c.starts_with("oc_loopback_session="))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB the test may switch to another sign-in mode"]
async fn oidc_sign_in_names_people_across_records_falling_back_to_username_then_email() {
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let env = OidcTestEnv::new(pool).await;

    for (member, subject) in [
        ("op-username", "sub-username"),
        ("op-email", "sub-email"),
        ("op-named", "sub-named"),
        ("op-admin-set", "sub-admin-set"),
        ("op-userinfo", "sub-userinfo"),
    ] {
        env.seed_member(member, crate::access::Role::Operator, subject)
            .await;
    }

    // Administrator-set profile must not be overwritten by a bare provider username.
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, created_by_member_id)
         VALUES ($1, 'op-admin-set', 'Admin Named', 'op-named')",
    )
    .bind(&env.workspace)
    .execute(&env.pool)
    .await
    .unwrap();

    // 1. Provider sends no name claim, only preferred_username and email -> falls back to username.
    let username_cookie = env
        .sign_in_with_claims(
            "sub-username",
            &IdpPersonClaims {
                name: None,
                username: Some("ilker"),
                email: Some("ilker@example.invalid"),
                email_verified: Some(true),
                userinfo_json: None,
                methods: None,
            },
        )
        .await;

    // 2. Provider sends neither name nor preferred_username, only email -> falls back to email.
    let email_cookie = env
        .sign_in_with_claims(
            "sub-email",
            &IdpPersonClaims {
                name: None,
                username: None,
                email: Some("email-only@example.invalid"),
                email_verified: Some(true),
                userinfo_json: None,
                methods: None,
            },
        )
        .await;

    // 3. Provider sends full name -> name wins over username and email.
    let _named_cookie = env
        .sign_in_with_claims(
            "sub-named",
            &IdpPersonClaims {
                name: Some("Priya Shah"),
                username: Some("pshah"),
                email: Some("priya@example.invalid"),
                email_verified: Some(true),
                userinfo_json: None,
                methods: None,
            },
        )
        .await;

    // 4. Existing admin-set display name stays intact; missing contact_email is filled in.
    let _admin_set_cookie = env
        .sign_in_with_claims(
            "sub-admin-set",
            &IdpPersonClaims {
                name: None,
                username: Some("admin-user"),
                email: Some("admin-set@example.invalid"),
                email_verified: Some(true),
                userinfo_json: None,
                methods: None,
            },
        )
        .await;

    // 5. ID token omits person claims; UserInfo supplies preferred_username.
    let _userinfo_cookie = env
        .sign_in_with_claims(
            "sub-userinfo",
            &IdpPersonClaims {
                name: None,
                username: None,
                email: None,
                email_verified: None,
                userinfo_json: Some(
                    r#"{"sub":"sub-userinfo","preferred_username":"from-userinfo"}"#.to_owned(),
                ),
                methods: None,
            },
        )
        .await;

    // Create a Program scope entry as op-username and verify entry history names them ("ilker").
    let (status, created_scope) = env
        .api_json(
            "/api/program/scope",
            &username_cookie,
            Some(json!({
                "workspaceId": env.workspace,
                "memberId": "op-username",
                "requestId": "oidc-scope-1",
                "kind": "system",
                "name": "Payments API",
                "description": "Processes card payments."
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created_scope}");
    let scope_id = created_scope["entry"]["id"].as_str().unwrap();

    let (status, scope_detail) = env
        .api_json(
            &format!("/api/program/scope/{scope_id}"),
            &username_cookie,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{scope_detail}");
    assert_eq!(
        scope_detail["periods"][0]["enteredBy"]["displayName"], "ilker",
        "scope entry history must name the sign-in username: {scope_detail}"
    );

    // Create a Program scope entry as op-email and verify entry history falls back to email.
    let (status, email_scope) = env
        .api_json(
            "/api/program/scope",
            &email_cookie,
            Some(json!({
                "workspaceId": env.workspace,
                "memberId": "op-email",
                "requestId": "oidc-scope-2",
                "kind": "environment",
                "name": "Production",
                "description": "Production cluster."
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{email_scope}");
    let email_scope_id = email_scope["entry"]["id"].as_str().unwrap();
    let (status, email_scope_detail) = env
        .api_json(
            &format!("/api/program/scope/{email_scope_id}"),
            &email_cookie,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{email_scope_detail}");
    assert_eq!(
        email_scope_detail["periods"][0]["enteredBy"]["displayName"], "email-only@example.invalid",
        "scope entry history must fall back to email when name and username are absent: {email_scope_detail}"
    );

    // Seed a decided GitHub repository and verify repository decision names op-username ("ilker").
    sqlx::query(
        "INSERT INTO github_repositories (
             workspace_id, installation_id, repository_id, full_name, accessible,
             decision, scope_entry_id, decided_name, decided_by_member_id, decided_at
         )
         VALUES ($1, 77, 1001, 'example/payments', true, 'selected', $2::bigint, 'example/payments', 'op-username', statement_timestamp())",
    )
    .bind(&env.workspace)
    .bind(scope_id)
    .execute(&env.pool)
    .await
    .unwrap();
    let mut conn = env.pool.acquire().await.unwrap();
    let repo_report = crate::github_repositories::report(
        &mut conn,
        &env.workspace,
        std::num::NonZeroU64::new(77).unwrap(),
    )
    .await
    .unwrap();
    let repo_json = serde_json::to_value(&repo_report).unwrap();
    assert_eq!(repo_json["repositories"].as_array().unwrap().len(), 1);
    assert_eq!(
        repo_json["repositories"][0]["decidedBy"]["displayName"], "ilker",
        "repository decision must name the sign-in username: {repo_json}"
    );

    // Verify the assignment member picker (used by the create-controls wizard Owner step).
    let (status, picker) = env
        .api_json(
            &format!(
                "/api/workspace/members?workspaceId={}&memberId=op-username&role=operator",
                env.workspace
            ),
            &username_cookie,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{picker}");
    let by_id: BTreeMap<&str, (&str, Option<&str>)> = picker["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["memberId"].as_str().unwrap(),
                (
                    entry["displayName"].as_str().unwrap(),
                    entry["contactEmail"].as_str(),
                ),
            )
        })
        .collect();
    assert_eq!(
        by_id.get("op-username"),
        Some(&("ilker", Some("ilker@example.invalid")))
    );
    assert_eq!(
        by_id.get("op-email"),
        Some(&(
            "email-only@example.invalid",
            Some("email-only@example.invalid")
        ))
    );
    assert_eq!(
        by_id.get("op-named"),
        Some(&("Priya Shah", Some("priya@example.invalid")))
    );
    assert_eq!(
        by_id.get("op-admin-set"),
        Some(&("Admin Named", Some("admin-set@example.invalid")))
    );
    assert_eq!(by_id.get("op-userinfo"), Some(&("from-userinfo", None)));

    // Verify the Members directory reflects the same fallback names.
    let (status, directory) = env.api_json("/api/members", &username_cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{directory}");
    let dir_names: BTreeMap<&str, Option<&str>> = directory["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["memberId"].as_str().unwrap(),
                entry["displayName"].as_str(),
            )
        })
        .collect();
    assert_eq!(dir_names.get("op-username"), Some(&Some("ilker")));
    assert_eq!(
        dir_names.get("op-email"),
        Some(&Some("email-only@example.invalid"))
    );
    assert_eq!(dir_names.get("op-named"), Some(&Some("Priya Shah")));
    assert_eq!(dir_names.get("op-admin-set"), Some(&Some("Admin Named")));
    assert_eq!(dir_names.get("op-userinfo"), Some(&Some("from-userinfo")));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB the test may switch to another sign-in mode"]
async fn oidc_sign_in_ignores_unverified_or_missing_email_verified_claim() {
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let env = OidcTestEnv::new(pool).await;

    for (member, subject) in [
        ("op-verified", "sub-verified"),
        ("op-false-user", "sub-false-user"),
        ("op-false-only", "sub-false-only"),
        ("op-missing-user", "sub-missing-user"),
        ("op-missing-only", "sub-missing-only"),
    ] {
        env.seed_member(member, crate::access::Role::Operator, subject)
            .await;
    }

    let verified_cookie = env
        .sign_in_with_claims(
            "sub-verified",
            &IdpPersonClaims {
                email: Some("verified@example.invalid"),
                email_verified: Some(true),
                ..Default::default()
            },
        )
        .await;
    let _ = env
        .sign_in_with_claims(
            "sub-false-user",
            &IdpPersonClaims {
                username: Some("corp-false"),
                email: Some("false@example.invalid"),
                email_verified: Some(false),
                ..Default::default()
            },
        )
        .await;
    let _ = env
        .sign_in_with_claims(
            "sub-false-only",
            &IdpPersonClaims {
                email: Some("false-only@example.invalid"),
                email_verified: Some(false),
                ..Default::default()
            },
        )
        .await;
    let _ = env
        .sign_in_with_claims(
            "sub-missing-user",
            &IdpPersonClaims {
                username: Some("corp-missing"),
                email: Some("missing@example.invalid"),
                email_verified: None,
                ..Default::default()
            },
        )
        .await;
    let _ = env
        .sign_in_with_claims(
            "sub-missing-only",
            &IdpPersonClaims {
                email: Some("missing-only@example.invalid"),
                email_verified: None,
                ..Default::default()
            },
        )
        .await;

    let (status, directory) = env.api_json("/api/members", &verified_cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{directory}");
    let profiles: BTreeMap<&str, (Option<&str>, Option<&str>)> = directory["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["memberId"].as_str().unwrap(),
                (
                    entry["displayName"].as_str(),
                    entry["contactEmail"].as_str(),
                ),
            )
        })
        .collect();
    assert_eq!(
        profiles.get("op-verified"),
        Some(&(
            Some("verified@example.invalid"),
            Some("verified@example.invalid")
        ))
    );
    assert_eq!(
        profiles.get("op-false-user"),
        Some(&(Some("corp-false"), None))
    );
    assert_eq!(profiles.get("op-false-only"), Some(&(None, None)));
    assert_eq!(
        profiles.get("op-missing-user"),
        Some(&(Some("corp-missing"), None))
    );
    assert_eq!(profiles.get("op-missing-only"), Some(&(None, None)));
}

impl OidcTestEnv {
    /// Adds a member with no linked identity, and an invitation for them; returns its code.
    async fn invite(&self, member_id: &str, contact_email: Option<&str>) -> String {
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(&self.workspace)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ($1, $2, 'participant')",
        )
        .bind(&self.workspace)
        .bind(member_id)
        .execute(&self.pool)
        .await
        .unwrap();
        if let Some(email) = contact_email {
            sqlx::query(
                "INSERT INTO workspace_member_profiles (workspace_id, member_id, contact_email, created_at)
                 VALUES ($1, $2, $3, statement_timestamp())",
            )
            .bind(&self.workspace)
            .bind(member_id)
            .bind(email)
            .execute(&self.pool)
            .await
            .unwrap();
        }
        let mut tx = self.pool.begin().await.unwrap();
        let issued = crate::members::store::issue_identity_invitation(
            &mut tx,
            &self.workspace,
            member_id,
            "owner",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        issued.code
    }

    async fn linked_member(&self, subject: &str) -> Option<String> {
        sqlx::query_scalar(
            "SELECT member_id FROM oidc_identities WHERE workspace_id = $1 AND issuer = $2 AND subject = $3",
        )
        .bind(&self.workspace)
        .bind(&self.fixture.issuer)
        .bind(subject)
        .fetch_optional(&self.pool)
        .await
        .unwrap()
    }

    async fn invitations(&self, member_id: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM identity_invitations WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&self.workspace)
        .bind(member_id)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    fn workspace_form(&self) -> String {
        form_urlencoded::Serializer::new(String::new())
            .append_pair("workspaceId", &self.workspace)
            .finish()
    }
}

fn invitation_form(code: &str) -> String {
    form_urlencoded::Serializer::new(String::new())
        .append_pair("invitation", code)
        .finish()
}

fn location(response: &Response) -> &str {
    response.headers()[header::LOCATION].to_str().unwrap()
}

fn starts_session(response: &Response) -> bool {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|cookie| {
            cookie.starts_with("oc_loopback_session=")
                && !cookie.starts_with("oc_loopback_session=;")
        })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB the test may switch to another sign-in mode"]
async fn an_invitation_link_links_the_first_identity_that_signs_in_with_it_and_works_once() {
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let env = OidcTestEnv::with_mode(pool, true).await;
    let code = env.invite("ines", None).await;

    let (_, options) = env.api_json("/api/authentication", "", None).await;
    assert_eq!(options["oidc"], true);
    assert!(options["workspaceId"].is_null());
    // The invitation, never an accompanying workspace hint, selects the membership.
    let form = format!("{}&workspaceId=default", invitation_form(&code));
    let response = env
        .flow(form, "sub-ines", None, &IdpPersonClaims::default())
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/");
    assert!(starts_session(&response));
    assert_eq!(env.linked_member("sub-ines").await.as_deref(), Some("ines"));
    assert_eq!(env.invitations("ines").await, 0);

    // The same identity signs in again by the workspace, without the link.
    let again = env
        .flow(
            env.workspace_form(),
            "sub-ines",
            None,
            &IdpPersonClaims::default(),
        )
        .await;
    assert!(starts_session(&again));

    // The used link names no workspace any more, so a second person cannot use it.
    let reused = env.start(invitation_form(&code)).await;
    assert_eq!(reused.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&reused), "/?signIn=invitation_invalid");
    assert_eq!(env.linked_member("sub-someone-else").await, None);

    // A malformed code is refused before anything is stored.
    assert_eq!(
        env.start(invitation_form("not-a-code")).await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB the test may switch to another sign-in mode"]
async fn an_invitation_link_does_not_move_an_identity_that_already_belongs_to_a_member() {
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let env = OidcTestEnv::new(pool).await;
    env.seed_member("owner", crate::access::Role::Operator, "sub-owner")
        .await;
    let code = env.invite("ines", None).await;

    // The owner opens Ines's link by mistake: they sign in as themselves, and the invitation stays.
    let response = env
        .flow(
            invitation_form(&code),
            "sub-owner",
            None,
            &IdpPersonClaims::default(),
        )
        .await;
    assert!(starts_session(&response));
    assert_eq!(
        env.linked_member("sub-owner").await.as_deref(),
        Some("owner")
    );
    assert_eq!(env.invitations("ines").await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB the test may switch to another sign-in mode"]
async fn a_verified_email_claims_the_one_invitation_with_that_contact_email_and_nothing_else_does()
{
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let env = OidcTestEnv::new(pool).await;
    env.invite("mara", Some("mara@example.invalid")).await;
    env.invite("twin-a", Some("twin@example.invalid")).await;
    env.invite("twin-b", Some("twin@example.invalid")).await;

    // An email the provider did not verify claims nothing.
    let unverified = env
        .flow(
            env.workspace_form(),
            "sub-mara-unverified",
            None,
            &IdpPersonClaims {
                email: Some("mara@example.invalid"),
                email_verified: Some(false),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(location(&unverified), "/?signIn=not_a_member");
    assert!(!starts_session(&unverified));
    assert_eq!(env.linked_member("sub-mara-unverified").await, None);

    // A verified email, in any case, claims the one invitation with that contact email.
    let verified = env
        .flow(
            env.workspace_form(),
            "sub-mara",
            None,
            &IdpPersonClaims {
                email: Some("Mara@Example.invalid"),
                email_verified: Some(true),
                ..Default::default()
            },
        )
        .await;
    assert!(starts_session(&verified));
    assert_eq!(env.linked_member("sub-mara").await.as_deref(), Some("mara"));
    assert_eq!(env.invitations("mara").await, 0);

    // Two invited members share an email: neither is claimed by it.
    let shared = env
        .flow(
            env.workspace_form(),
            "sub-twin",
            None,
            &IdpPersonClaims {
                email: Some("twin@example.invalid"),
                email_verified: Some(true),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(location(&shared), "/?signIn=not_a_member");
    assert_eq!(env.linked_member("sub-twin").await, None);
    assert_eq!(env.invitations("twin-a").await, 1);

    // An identity nobody invited lands on the sign-in screen with the reason, without a session.
    let stranger = env
        .flow(
            env.workspace_form(),
            "sub-stranger",
            None,
            &IdpPersonClaims::default(),
        )
        .await;
    assert_eq!(location(&stranger), "/?signIn=not_a_member");
    assert!(!starts_session(&stranger));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_member_list_shows_whether_the_latest_identity_sign_in_used_a_second_factor() {
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let env = OidcTestEnv::new(pool).await;
    env.seed_member("admin", crate::access::Role::Operator, "sub-admin")
        .await;
    env.seed_member("pat", crate::access::Role::Operator, "sub-pat")
        .await;
    sqlx::query("UPDATE workspace_members SET presets = $2 WHERE workspace_id = $1")
        .bind(&env.workspace)
        .bind(&[crate::capabilities::Preset::Administrator][..])
        .execute(&env.pool)
        .await
        .unwrap();
    let factor = |members: &Value, id: &str| {
        members["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|member| member["memberId"] == id)
            .unwrap()["secondFactor"]
            .clone()
    };
    // This deployment requires the approved MFA context, so a sign-in counts as two-factor whatever
    // `amr` names; a member who has not signed in through the provider has no answer yet.
    let password = IdpPersonClaims {
        methods: Some(&["pwd"][..]),
        ..IdpPersonClaims::default()
    };
    let admin = env.sign_in_with_claims("sub-admin", &password).await;
    let (status, members) = env.api_json("/api/members", &admin, None).await;
    assert_eq!(status, StatusCode::OK, "{members}");
    assert_eq!(factor(&members, "admin"), true);
    assert_eq!(factor(&members, "pat"), Value::Null);

    env.sign_in_with_claims("sub-pat", &IdpPersonClaims::default())
        .await;
    let (_, members) = env.api_json("/api/members", &admin, None).await;
    assert_eq!(factor(&members, "pat"), true);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_member_list_pages_through_members_who_need_an_action_then_active_then_deactivated() {
    let _serial = purge_policy_turn().await;
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let env = OidcTestEnv::new(pool).await;
    env.seed_member("admin", crate::access::Role::Operator, "sub-admin")
        .await;
    sqlx::query("UPDATE workspace_members SET presets = $2 WHERE workspace_id = $1")
        .bind(&env.workspace)
        .bind(&[crate::capabilities::Preset::Administrator][..])
        .execute(&env.pool)
        .await
        .unwrap();
    // One more invited member than a page holds, none of them signed in yet.
    let invited: Vec<String> = (0..=crate::assignment_members::PAGE_SIZE)
        .map(|index| format!("a{index:02}"))
        .collect();
    for member in &invited {
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ($1, $2, 'tester')",
        )
        .bind(&env.workspace)
        .bind(member)
        .execute(&env.pool)
        .await
        .unwrap();
    }
    let admin = env
        .sign_in_with_claims("sub-admin", &IdpPersonClaims::default())
        .await;
    let (status, ended) = env
        .api_json(
            "/api/members/a05/deactivate",
            &admin,
            Some(
                json!({ "workspaceId": env.workspace, "memberId": "admin", "requestId": "end-a05" }),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{ended}");

    let listed = |page: &Value| -> Vec<(String, String)> {
        page["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| {
                (
                    member["memberId"].as_str().unwrap().to_owned(),
                    member["standing"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let (status, first) = env.api_json("/api/members", &admin, None).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let waiting: Vec<(String, String)> = invited
        .iter()
        .filter(|member| *member != "a05")
        .map(|member| (member.clone(), "needsAction".to_owned()))
        .collect();
    assert_eq!(listed(&first), waiting);
    let totals = json!({ "needsAction": 30, "active": 1, "deactivated": 1 });
    assert_eq!(first["totals"], totals);
    let last = invited.last().unwrap();
    assert_eq!(first["nextAfter"], format!("0:{last}"));

    let (status, second) = env
        .api_json(&format!("/api/members?after=0:{last}"), &admin, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(
        listed(&second),
        [
            ("admin".to_owned(), "active".to_owned()),
            ("a05".to_owned(), "deactivated".to_owned()),
        ]
    );
    assert_eq!(second["totals"], totals);
    assert!(second["nextAfter"].is_null(), "{second}");

    // The member the cursor names is deactivated between the two reads: the next page still
    // holds every active member, and the deactivated one shows once, in its new group.
    let (status, ended) = env
        .api_json(
            &format!("/api/members/{last}/deactivate"),
            &admin,
            Some(
                json!({ "workspaceId": env.workspace, "memberId": "admin", "requestId": "end-last" }),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    let (status, stale) = env
        .api_json(&format!("/api/members?after=0:{last}"), &admin, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{stale}");
    assert_eq!(
        listed(&stale),
        [
            ("admin".to_owned(), "active".to_owned()),
            ("a05".to_owned(), "deactivated".to_owned()),
            (last.clone(), "deactivated".to_owned()),
        ]
    );
    assert_eq!(
        stale["totals"],
        json!({ "needsAction": 29, "active": 1, "deactivated": 2 })
    );

    // A page that starts after an active member goes on with the deactivated ones.
    let (_, rest) = env
        .api_json("/api/members?after=1:admin", &admin, None)
        .await;
    assert_eq!(
        listed(&rest),
        [
            ("a05".to_owned(), "deactivated".to_owned()),
            (last.clone(), "deactivated".to_owned()),
        ]
    );

    // A cursor without its standing, or with one the list does not have, is refused.
    for cursor in ["a30", "3:a30", "0:", "x:a30"] {
        let (status, refused) = env
            .api_json(&format!("/api/members?after={cursor}"), &admin, None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{cursor}: {refused}");
    }
}

async fn deployment_oidc_policy_supersedes_workspace_saml(env: &OidcTestEnv) {
    use nornir_auth_saml::test_support::{
        ResponseParams, Sign, encode, idp_metadata_xml, response_xml, sign_response,
    };
    for id in ["owner", "other"] {
        env.seed_member(id, crate::access::Role::Operator, id).await;
        sqlx::query(
            "INSERT INTO workspace_member_profiles (workspace_id,member_id,contact_email)
            VALUES ($1,$2,$3)",
        )
        .bind(&env.workspace)
        .bind(id)
        .bind(format!("{id}@example.org"))
        .execute(&env.pool)
        .await
        .unwrap();
    }
    let other = env
        .sign_in_with_claims("other", &IdpPersonClaims::default())
        .await;
    sqlx::query(
        "INSERT INTO workspace_saml
            (workspace_id,revision,metadata_xml,email_attribute,name_attribute,domains,enforced,tested_at,recovery_member,allow_idp_initiated)
         VALUES ($1,'r',$2,'email','name',ARRAY['example.org'],true,now(),'owner',true)",
    )
    .bind(&env.workspace)
    .bind(idp_metadata_xml("issuer", "https://idp.example.org/sso"))
    .execute(&env.pool)
    .await
    .unwrap();

    // A workspace cannot lock out a member who met the deployment's OIDC policy.
    assert_eq!(
        env.api_json("/api/session", &other, None).await.0,
        StatusCode::OK
    );
    env.complete("other", None, None).await;
    let owner = env
        .sign_in_with_claims("owner", &IdpPersonClaims::default())
        .await;
    assert_eq!(
        env.api_json("/api/session", &owner, None).await.0,
        StatusCode::OK
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='break_glass_sign_in'",
    )
    .bind(&env.workspace)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(events, 0);
    let (_, options) = env.api_json("/api/authentication", &owner, None).await;
    assert_eq!(options["oidc"], true);
    assert_ne!(options["saml"], true);
    for path in ["/api/saml/start", "/api/workspace/saml/test"] {
        let (status, _) = env
            .api_json(path, &owner, Some(json!({"workspaceId":env.workspace})))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // A valid unsolicited assertion is refused even on a stale preview process.
    let base = format!("{OIDC_ORIGIN}/api/saml/{}", env.workspace);
    let mut params = ResponseParams::new(
        "issuer",
        "other",
        &format!("{base}/metadata"),
        &format!("{base}/acs"),
        Utc::now().timestamp(),
    );
    params.attributes = vec![
        ("email".into(), vec!["other@example.org".into()]),
        ("name".into(), vec!["Other".into()]),
    ];
    let assertion = encode(&sign_response(&response_xml(&params), Sign::Assertion));
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", &assertion)
        .append_pair("confirm", "yes")
        .finish();
    let preview = crate::app(
        crate::AppState {
            pool: env.pool.clone(),
            evidence_store: None,
            access: crate::access::AccessPolicy::new(OIDC_ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let send = |app: &Router, form: String| {
        app.clone().oneshot(
            Request::post(format!("/api/saml/{}/acs", env.workspace))
                .header(header::ORIGIN, OIDC_ORIGIN)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
    };
    let post = |app: &Router| send(app, form.clone());
    for router in [&env.router, &preview] {
        assert_eq!(
            location(&post(router).await.unwrap()),
            "/?signIn=not_finished"
        );
    }
    // The same assertion works only after the deployment explicitly returns to preview.
    activate_policy(&env.pool, None, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        location(&post(&env.router).await.unwrap()),
        "/?signIn=not_finished"
    );
    // The page that asks first posts back to itself. Under `no-referrer` a browser would send
    // `Origin: null` with that form, which is refused.
    let asked = send(&preview, form.replace("&confirm=yes", ""))
        .await
        .unwrap();
    assert_eq!(asked.status(), StatusCode::OK);
    assert_eq!(asked.headers()[header::REFERRER_POLICY], "same-origin");
    let response = post(&preview).await.unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let session = || {
        preview.clone().oneshot(
            Request::get("/api/session")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
    };
    assert_eq!(session().await.unwrap().status(), StatusCode::OK);
    sqlx::query("UPDATE oidc_session_policy SET generation=generation+1 WHERE id")
        .execute(&env.pool)
        .await
        .unwrap();
    assert_eq!(session().await.unwrap().status(), StatusCode::UNAUTHORIZED);
}
