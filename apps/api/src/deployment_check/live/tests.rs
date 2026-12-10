use std::{
    io,
    num::NonZeroU64,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    extract::Path,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use chrono::{Datelike, Duration, Utc};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType, date_time_ymd};
use rustls::{
    RootCertStore, ServerConfig,
    crypto::ring,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_rustls::TlsAcceptor;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;
use url::Url;

use super::*;
use crate::{
    github_transport::{AppCredentials, GitHubTransport, Repository},
    oidc_provider::Config,
};

const CLIENT_SECRET: &str = "synthetic-oidc-client-secret-for-test-only";
const INSTALLATION_TOKEN: &str = "ghs_synthetic_installation_token_for_test_only";
const REQUIRED_ACR: &str = "fixture-high-assurance";

fn assert_probe(probe: &Probe, id: ProbeId, status: Status, code: &str) {
    assert_eq!(
        (probe.id, probe.status, probe.code),
        (id, status, code),
        "{probe:?}"
    );
}

struct Server {
    address: String,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(router: Router) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server { address, task }
}

async fn closed_address() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().to_string()
}

// ---- OIDC ----

#[derive(Clone, Copy)]
enum Issuer {
    Healthy {
        acr: Option<&'static [&'static str]>,
    },
    ClaimsAnotherName,
    NoDiscoveryDocument,
    BrokenKeySet,
}

async fn issuer(mode: Issuer) -> (Server, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/realms/fixture", listener.local_addr().unwrap());
    let document_base = base.clone();
    let router = Router::new()
        .route(
            "/realms/fixture/.well-known/openid-configuration",
            get(move || {
                let base = document_base.clone();
                async move {
                    match mode {
                        Issuer::NoDiscoveryDocument => StatusCode::NOT_FOUND.into_response(),
                        _ => {
                            let claimed = if matches!(mode, Issuer::ClaimsAnotherName) {
                                format!("{base}/other")
                            } else {
                                base.clone()
                            };
                            let mut document = json!({
                                "issuer": claimed,
                                "authorization_endpoint": format!("{base}/authorization"),
                                "token_endpoint": format!("{base}/token"),
                                "jwks_uri": format!("{base}/keys"),
                                "response_types_supported": ["code"],
                                "subject_types_supported": ["public"],
                                "id_token_signing_alg_values_supported": ["RS256"],
                            });
                            if let Issuer::Healthy { acr: Some(values) } = mode {
                                document["acr_values_supported"] = json!(values);
                            }
                            Json(document).into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/realms/fixture/keys",
            get(move || async move {
                if matches!(mode, Issuer::BrokenKeySet) {
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                } else {
                    Json(json!({"keys": []})).into_response()
                }
            }),
        );
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (
        Server {
            address: base.clone(),
            task,
        },
        base,
    )
}

fn oidc_config(issuer: &str) -> Config<'_> {
    Config {
        issuer,
        client_id: "fixture-client",
        client_secret: Some(CLIENT_SECRET),
        redirect_uri: "http://127.0.0.1:3000/api/oidc/callback",
        required_acr: Some(REQUIRED_ACR),
        allow_loopback_http: true,
    }
}

#[tokio::test]
async fn a_wrong_issuer_fails_with_the_issuer_discovery_reason() {
    let (_unreachable_guard, _) = issuer(Issuer::NoDiscoveryDocument).await;
    let unreachable = format!("http://{}/realms/fixture", closed_address().await);
    let mut cases = vec![unreachable];
    for mode in [
        Issuer::ClaimsAnotherName,
        Issuer::NoDiscoveryDocument,
        Issuer::BrokenKeySet,
    ] {
        let (server, base) = issuer(mode).await;
        cases.push(base);
        std::mem::forget(server);
    }
    for base in cases {
        let (probe, provider) = oidc::discovery(oidc_config(&base)).await;
        assert_probe(
            &probe,
            ProbeId::OidcDiscovery,
            Status::Failed,
            "issuer_discovery_failed",
        );
        assert!(provider.is_none());
        assert!(probe.hint.is_some());
    }
}

#[tokio::test]
async fn the_required_assurance_level_must_be_advertised_by_the_provider() {
    let listed: &'static [&'static str] = &[REQUIRED_ACR, "other"];
    let unlisted: &'static [&'static str] = &["other"];
    for (acr, expected) in [
        (Some(listed), (Status::Ok, "acr_advertised")),
        (Some(unlisted), (Status::Failed, "acr_not_advertised")),
        (None, (Status::Warning, "acr_unpublished")),
    ] {
        let (_server, base) = issuer(Issuer::Healthy { acr }).await;
        let (discovery, provider) = oidc::discovery(oidc_config(&base)).await;
        assert_probe(
            &discovery,
            ProbeId::OidcDiscovery,
            Status::Ok,
            "issuer_discovered",
        );
        let probe = oidc::acr(&provider.unwrap());
        assert_probe(&probe, ProbeId::OidcAcr, expected.0, expected.1);
    }
}

// ---- GitHub ----

#[derive(Clone)]
struct Installation {
    mint: StatusCode,
    permissions: Value,
    repositories: Value,
}

impl Installation {
    fn healthy() -> Self {
        Self {
            mint: StatusCode::CREATED,
            permissions: json!({"metadata": "read", "pull_requests": "read"}),
            repositories: json!({
                "total_count": 1,
                "repositories": [{"id": 42, "full_name": "example/app"}]
            }),
        }
    }
}

async fn github(fixture: Installation) -> (Server, GitHubTransport) {
    let minted = fixture.clone();
    let router = Router::new()
        .route(
            "/app/installations/{id}/access_tokens",
            post(move |Path(_id): Path<String>| {
                let fixture = minted.clone();
                async move {
                    if fixture.mint == StatusCode::CREATED {
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "token": INSTALLATION_TOKEN,
                                "permissions": fixture.permissions,
                            })),
                        )
                            .into_response()
                    } else {
                        fixture.mint.into_response()
                    }
                }
            }),
        )
        .route(
            "/installation/repositories",
            get(move || {
                let repositories = fixture.repositories.clone();
                async move { Json(repositories) }
            }),
        );
    let server = serve(router).await;
    let transport =
        GitHubTransport::with_api(Url::parse(&format!("http://{}/", server.address)).unwrap())
            .unwrap();
    (server, transport)
}

fn private_key() -> Vec<u8> {
    crate::test_support::rsa_private_key_pem().to_vec()
}

fn credentials(key: &[u8]) -> AppCredentials {
    AppCredentials::new(
        NonZeroU64::new(1).unwrap(),
        NonZeroU64::new(2).unwrap(),
        key,
    )
    .unwrap()
}

const REPOSITORY: Repository<'static> = Repository {
    owner: "example",
    name: "app",
};

#[tokio::test]
async fn an_app_that_cannot_see_the_repository_is_scope_denied_not_an_invalid_key() {
    let key = private_key();
    let credentials = credentials(&key);
    let mut wrong_permissions = Installation::healthy();
    wrong_permissions.permissions = json!({"metadata": "read", "pull_requests": "write"});
    let mut other_repository = Installation::healthy();
    other_repository.repositories = json!({
        "total_count": 1,
        "repositories": [{"id": 43, "full_name": "example/another"}]
    });
    for (fixture, status, code) in [
        (Installation::healthy(), Status::Ok, "repository_visible"),
        (
            Installation {
                mint: StatusCode::NOT_FOUND,
                ..Installation::healthy()
            },
            Status::Failed,
            "repository_scope_denied",
        ),
        (
            Installation {
                mint: StatusCode::UNPROCESSABLE_ENTITY,
                ..Installation::healthy()
            },
            Status::Failed,
            "repository_scope_denied",
        ),
        (wrong_permissions, Status::Failed, "repository_scope_denied"),
        (other_repository, Status::Failed, "repository_scope_denied"),
        (
            Installation {
                mint: StatusCode::UNAUTHORIZED,
                ..Installation::healthy()
            },
            Status::Failed,
            "invalid_app_credentials",
        ),
        (
            Installation {
                mint: StatusCode::TOO_MANY_REQUESTS,
                ..Installation::healthy()
            },
            Status::Failed,
            "rate_limited",
        ),
        (
            Installation {
                mint: StatusCode::INTERNAL_SERVER_ERROR,
                ..Installation::healthy()
            },
            Status::Failed,
            "github_unreachable",
        ),
    ] {
        let (_server, transport) = github(fixture).await;
        let probe = github::app(&transport, &credentials, Some(&REPOSITORY)).await;
        assert_probe(&probe, ProbeId::GithubApp, status, code);
    }
}

// ---- Google ----

#[test]
fn every_google_client_answer_has_its_own_reason() {
    use open_compliance_google_workspace::oauth::ClientStatus;
    for (status, expected, code) in [
        (ClientStatus::Accepted, Status::Ok, "client_accepted"),
        (ClientStatus::Rejected, Status::Failed, "client_rejected"),
        (
            ClientStatus::Unexpected,
            Status::Failed,
            "unexpected_response",
        ),
        (
            ClientStatus::Unreachable,
            Status::Failed,
            "google_unreachable",
        ),
    ] {
        assert_probe(
            &google::outcome(status),
            ProbeId::GoogleClient,
            expected,
            code,
        );
    }
}

// ---- TLS ----

struct Authority {
    certificate: rcgen::Certificate,
    key: KeyPair,
}

fn authority() -> Authority {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "Test authority");
    let key = KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    Authority { certificate, key }
}

fn set_validity(params: &mut CertificateParams, from_days: i64, until_days: i64) {
    let day = |days: i64| (Utc::now() + Duration::days(days)).date_naive();
    let (from, until) = (day(from_days), day(until_days));
    params.not_before = date_time_ymd(from.year(), from.month() as u8, from.day() as u8);
    params.not_after = date_time_ymd(until.year(), until.month() as u8, until.day() as u8);
}

async fn tls_endpoint(authority: &Authority, expires_in_days: i64) -> (Server, String) {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    set_validity(&mut params, -800, expires_in_days);
    let key = KeyPair::generate().unwrap();
    let leaf = params
        .signed_by(&key, &authority.certificate, &authority.key)
        .unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(tcp).await;
            });
        }
    });
    (
        Server {
            address: origin.clone(),
            task,
        },
        origin,
    )
}

fn trusting(authority: &Authority) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(authority.certificate.der().clone()).unwrap();
    roots
}

#[tokio::test]
async fn a_certificate_inside_the_warning_window_is_a_warning_not_a_pass() {
    let authority = authority();
    let (_server, origin) = tls_endpoint(&authority, 10).await;
    let probe =
        tls::certificate_trusting(&origin, Threshold::Value(30), trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Warning,
        "certificate_expires_soon",
    );
    assert!(probe.expires_at.is_some());

    let probe = tls::certificate_trusting(&origin, Threshold::Value(5), trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Ok,
        "certificate_valid",
    );
}

#[tokio::test]
async fn without_a_warning_window_the_expiry_is_reported_for_information() {
    let authority = authority();
    let (_server, origin) = tls_endpoint(&authority, 10).await;
    let probe = tls::certificate_trusting(&origin, Threshold::Unset, trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Ok,
        "certificate_valid",
    );
    let remaining = probe.expires_at.unwrap() - Utc::now();
    assert!(remaining > Duration::days(8) && remaining < Duration::days(11));
    let probe = tls::certificate_trusting(&origin, Threshold::Invalid, trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Failed,
        "invalid_setting",
    );
}

#[tokio::test]
async fn expired_untrusted_and_unreachable_endpoints_fail_with_their_own_reasons() {
    let authority = authority();
    let (_expired, origin) = tls_endpoint(&authority, -1).await;
    let probe = tls::certificate_trusting(&origin, Threshold::Unset, trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Failed,
        "certificate_expired",
    );

    let (_valid, origin) = tls_endpoint(&authority, 400).await;
    let probe = tls::certificate_trusting(&origin, Threshold::Unset, RootCertStore::empty()).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Failed,
        "certificate_untrusted",
    );

    let closed = format!("https://{}", closed_address().await);
    let probe = tls::certificate_trusting(&closed, Threshold::Unset, trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Failed,
        "endpoint_unreachable",
    );

    let probe = tls::certificate("http://127.0.0.1:3000", Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Skipped,
        "origin_not_https",
    );
}

// ---- Evidence directory ----

fn private_directory() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

#[tokio::test]
async fn the_evidence_directory_must_be_writable_and_report_its_free_space() {
    let probe = evidence::directory(None, Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Skipped,
        "not_configured",
    );

    let directory = private_directory();
    let probe = evidence::directory(Some(directory.path()), Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Ok,
        "directory_writable",
    );
    assert!(probe.free_mebibytes.is_some());
    let leftover = std::fs::read_dir(directory.path())
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".preflight-")
        });
    assert!(!leftover, "the probe file is removed");

    let probe = evidence::directory(Some(directory.path()), Threshold::Value(1)).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Ok,
        "directory_writable",
    );
    let probe = evidence::directory(Some(directory.path()), Threshold::Value(u64::MAX)).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Failed,
        "low_free_space",
    );
    let probe = evidence::directory(Some(directory.path()), Threshold::Invalid).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Failed,
        "invalid_setting",
    );

    let missing = directory.path().join("missing");
    let probe = evidence::directory(Some(&missing), Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Failed,
        "directory_invalid",
    );
}

#[tokio::test]
async fn an_evidence_directory_the_service_user_cannot_write_fails() {
    let directory = private_directory();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let probe = evidence::directory(Some(directory.path()), Threshold::Unset).await;
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    if tempfile::Builder::new()
        .tempfile_in(directory.path())
        .is_ok()
        && probe.status == Status::Ok
    {
        // Running as a user that ignores directory permissions: nothing to assert.
        return;
    }
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Failed,
        "directory_not_writable",
    );
}

// ---- Clock skew ----

#[test]
fn clock_skew_fails_only_beyond_a_configured_limit() {
    let skew = Duration::seconds(90);
    let probe = database::assess_skew(skew, Threshold::Unset);
    assert_probe(&probe, ProbeId::ClockSkew, Status::Ok, "clock_in_sync");
    assert_eq!(probe.clock_skew_seconds, Some(90));
    let probe = database::assess_skew(skew, Threshold::Value(120));
    assert_probe(&probe, ProbeId::ClockSkew, Status::Ok, "clock_in_sync");
    let probe = database::assess_skew(skew, Threshold::Value(30));
    assert_probe(
        &probe,
        ProbeId::ClockSkew,
        Status::Failed,
        "clock_skew_exceeded",
    );
    let probe = database::assess_skew(-skew, Threshold::Value(30));
    assert_probe(
        &probe,
        ProbeId::ClockSkew,
        Status::Failed,
        "clock_skew_exceeded",
    );
    assert_eq!(probe.clock_skew_seconds, Some(-90));
    let probe = database::assess_skew(skew, Threshold::Invalid);
    assert_probe(
        &probe,
        ProbeId::ClockSkew,
        Status::Failed,
        "invalid_setting",
    );
}

#[tokio::test]
async fn database_probes_are_skipped_without_a_database() {
    let probe = database::clock_skew(None, Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::ClockSkew,
        Status::Skipped,
        "database_unavailable",
    );
    let probe = database::active_operator(None, None, None, false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Skipped,
        "database_unavailable",
    );
    let probe = database::active_operator(None, None, None, true).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Skipped,
        "public_demo",
    );
}

#[test]
fn a_report_fails_only_when_a_probe_failed() {
    let warning = Probe::warning(
        ProbeId::TlsCertificate,
        "certificate_expires_soon",
        "Renew.",
    );
    let skipped = Probe::skipped(ProbeId::GithubApp, "not_enabled", "Not enabled.");
    assert!(Report::new(vec![warning, skipped]).ready);
    let failed = Probe::failed(ProbeId::OidcDiscovery, "issuer_discovery_failed", "Fix.");
    assert!(!Report::new(vec![failed]).ready);
}

// ---- Secrets ----

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

struct SinkWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for SinkWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Sink {
    type Writer = SinkWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SinkWriter(self.0.clone())
    }
}

#[tokio::test]
async fn no_probe_output_or_log_line_contains_a_key_secret_or_token() {
    let key = private_key();
    let pem = String::from_utf8(key.clone()).unwrap();
    let secrets: Vec<&str> = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .chain([CLIENT_SECRET, INSTALLATION_TOKEN])
        .collect();
    assert!(secrets.len() > 3);

    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = async {
        let (_issuer, base) = issuer(Issuer::Healthy {
            acr: Some(&[REQUIRED_ACR]),
        })
        .await;
        let (_github, transport) = github(Installation::healthy()).await;
        let credentials = credentials(&key);
        let mut probes = oidc::probes(&Setup::Disabled).await;
        let (discovery, provider) = oidc::discovery(oidc_config(&base)).await;
        probes.push(discovery);
        probes.push(oidc::acr(&provider.unwrap()));
        probes.push(github::app(&transport, &credentials, Some(&REPOSITORY)).await);
        let (_failing_github, failing) = github(Installation {
            mint: StatusCode::UNAUTHORIZED,
            ..Installation::healthy()
        })
        .await;
        probes.push(github::app(&failing, &credentials, Some(&REPOSITORY)).await);
        serde_json::to_string(&Report::new(probes)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in secrets {
        assert!(!output.contains(secret), "probe output leaked a secret");
        assert!(!logs.contains(secret), "a log line leaked a secret");
    }
}

// ---- Database-backed probes ----

async fn scratch_pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

async fn workspace_with(pool: &PgPool, role: &str) -> String {
    let workspace = crate::access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ($1, 'person', $2::workspace_role)")
        .bind(&workspace)
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    workspace
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_operator_probe_needs_an_operator_who_can_sign_in_at_the_configured_issuer() {
    let pool = scratch_pool().await;
    let only_reviewer = workspace_with(&pool, "reviewer").await;
    let operator = workspace_with(&pool, "operator").await;
    let issuer = "https://issuer.example";

    let probe = database::active_operator(Some(&pool), Some(&only_reviewer), None, false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Failed,
        "no_active_operator",
    );
    let probe = database::active_operator(Some(&pool), Some(&operator), None, false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Ok,
        "operator_present",
    );
    let probe = database::active_operator(Some(&pool), Some(&operator), Some(issuer), false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Failed,
        "operator_not_linked",
    );

    sqlx::query("INSERT INTO oidc_identities (workspace_id, issuer, subject, member_id) VALUES ($1, $2, 'subject', 'person')")
        .bind(&operator)
        .bind(issuer)
        .execute(&pool)
        .await
        .unwrap();
    let probe = database::active_operator(Some(&pool), Some(&operator), Some(issuer), false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Ok,
        "operator_present",
    );
    let probe = database::active_operator(
        Some(&pool),
        Some(&operator),
        Some("https://other.example"),
        false,
    )
    .await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Failed,
        "operator_not_linked",
    );
    let probe =
        database::active_operator(Some(&pool), Some(&only_reviewer), Some(issuer), false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Failed,
        "no_active_operator",
    );
    let probe = database::clock_skew(Some(&pool), Threshold::Unset).await;
    assert_probe(&probe, ProbeId::ClockSkew, Status::Ok, "clock_in_sync");
    assert!(probe.clock_skew_seconds.is_some());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_connector_workspace_must_exist_and_other_workspaces_stay_out_of_a_scoped_report() {
    let pool = scratch_pool().await;
    let existing = workspace_with(&pool, "operator").await;
    let missing = crate::access::random_token().unwrap();
    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: Setup::Disabled,
        google: Setup::Disabled,
        google_cloud: Setup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Ready(workspace.to_owned()),
        azure: Setup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: ConnectorSetup::Disabled,
        jamf_pro: ConnectorSetup::Disabled,
        kandji: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
        onepassword: ConnectorSetup::Disabled,
        pagerduty: ConnectorSetup::Disabled,
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let probes =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::ProwlerWorkspace,
        Status::Ok,
        "workspace_exists",
    );
    let probes =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::ProwlerWorkspace,
        Status::Failed,
        "workspace_missing",
    );
    let probes =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(
        probes.is_empty(),
        "another workspace's connector is not described"
    );
    let probes = database::connector_workspaces(
        Some(&pool),
        &target(&existing),
        Scope::Workspace(&existing),
    )
    .await;
    assert_eq!(probes.len(), 1);

    let report = run(&target(&existing), Some(&pool), Scope::Workspace(&existing)).await;
    let ids: Vec<_> = report.probes.iter().map(|probe| probe.id).collect();
    assert_eq!(
        ids,
        [
            ProbeId::OidcDiscovery,
            ProbeId::OidcAcr,
            ProbeId::TlsCertificate,
            ProbeId::GithubApp,
            ProbeId::GoogleClient,
            ProbeId::GoogleCloud,
            ProbeId::AzureConnection,
            ProbeId::AwsAccount,
            ProbeId::EntraConnection,
            ProbeId::OktaConnection,
            ProbeId::RipplingConnection,
            ProbeId::JumpcloudConnection,
            ProbeId::SupabaseConnection,
            ProbeId::VercelConnection,
            ProbeId::CloudflareConnection,
            ProbeId::NetlifyConnection,
            ProbeId::HerokuConnection,
            ProbeId::RenderConnection,
            ProbeId::DigitaloceanConnection,
            ProbeId::MongodbAtlasConnection,
            ProbeId::IntuneConnection,
            ProbeId::JamfProConnection,
            ProbeId::KandjiConnection,
            ProbeId::AzureDevopsConnection,
            ProbeId::BitbucketConnection,
            ProbeId::GitlabConnection,
            ProbeId::CrowdstrikeFalconConnection,
            ProbeId::MicrosoftDefenderEndpointConnection,
            ProbeId::DatadogConnection,
            ProbeId::Knowbe4Connection,
            ProbeId::OnepasswordConnection,
            ProbeId::PagerdutyConnection,
            ProbeId::BamboohrConnection,
            ProbeId::DeelConnection,
            ProbeId::JiraConnection,
            ProbeId::LinearConnection,
            ProbeId::SnykConnection,
            ProbeId::ProwlerWorkspace,
            ProbeId::EvidenceDirectory,
            ProbeId::ClockSkew,
            ProbeId::ActiveOperator,
        ]
    );
    assert!(report.ready);
}

#[test]
fn the_aws_probe_names_why_the_connector_was_refused() {
    use crate::aws_connector::ConfigError;

    let sign_in = super::aws::refusal(ConfigError::SignInRequired);
    assert_eq!(
        (sign_in.status, sign_in.code),
        (Status::Failed, "shared_sign_in_required")
    );
    let demo = super::aws::refusal(ConfigError::PublicDemo);
    assert_eq!((demo.status, demo.code), (Status::Failed, "public_demo"));
    let invalid = super::aws::refusal(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_REGIONS"));
    assert_eq!(
        (invalid.status, invalid.code),
        (Status::Failed, "invalid_configuration")
    );
}

#[test]
fn a_passing_azure_check_says_which_credential_source_signs_in() {
    use crate::azure::auth::CredentialSource;
    let hints: Vec<&str> = [
        CredentialSource::ClientSecret,
        CredentialSource::ClientCertificate,
        CredentialSource::AzureCli,
    ]
    .into_iter()
    .map(|source| {
        let probe = super::azure::verified(source);
        assert_eq!(probe.status, Status::Ok);
        probe
            .hint
            .expect("a passing check names its credential source")
    })
    .collect();
    assert!(hints[0] != hints[1] && hints[1] != hints[2] && hints[0] != hints[2]);
}

// ---- Rippling, Microsoft Entra ID and Okta ----

fn lookup<'a>(values: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        values.iter().find_map(|(name, value)| {
            (*name == key && !value.is_empty()).then(|| (*value).to_owned())
        })
    }
}

fn rsa_certificate_pem() -> String {
    crate::test_support::rsa_certificate_pem().to_owned()
}

fn ec_certificate_pem() -> (String, String) {
    let key = KeyPair::generate().unwrap();
    let key_pem = key.serialize_pem();
    let cert_pem = CertificateParams::new(Vec::new())
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem();
    (key_pem.clone(), format!("{key_pem}{cert_pem}"))
}

#[tokio::test]
async fn rippling_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let token_path = directory.path().join("rippling-token");
    let token_file = token_path.to_str().unwrap();

    let disabled = rippling::load_with(&policy, true, lookup(&[]));
    let probes = rippling::probes(&disabled, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = rippling::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind")]),
    );
    let probes = rippling::probes(&public_demo, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = rippling::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind")]),
    );
    let probes = rippling::probes(&no_oidc, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    let missing_workspace = rippling::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE", token_file)]),
    );
    let probes = rippling::probes(&missing_workspace, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "workspace_missing",
    );
    assert!(
        probes[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_RIPPLING_WORKSPACE")
    );

    let missing_token_file = rippling::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind")]),
    );
    let probes = rippling::probes(&missing_token_file, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "token_file_missing",
    );
    assert!(
        probes[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE")
    );
    let other_workspace_missing =
        rippling::probes(&missing_token_file, Scope::Workspace("other")).await;
    assert_probe(
        &other_workspace_missing[0],
        ProbeId::RipplingConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = rippling::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE", token_file),
        ]),
    );
    let missing_on_disk = rippling::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &missing_on_disk[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "   \n").unwrap();
    let empty_on_disk = rippling::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &empty_on_disk[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "bad\ntoken").unwrap();
    let malformed = rippling::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &malformed[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "rippling-fixture-token\n").unwrap();
    let ready = rippling::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::RipplingConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE")
    );

    let other_workspace = rippling::probes(&configured, Scope::Workspace("other")).await;
    assert_probe(
        &other_workspace[0],
        ProbeId::RipplingConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn entra_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let tenant = "11111111-1111-1111-1111-111111111111";
    let client = "22222222-2222-2222-2222-222222222222";
    let account = "33333333-3333-3333-3333-333333333333";
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("entra-secret");
    let cert_path = directory.path().join("entra-cert.pem");
    let secret_file = secret_path.to_str().unwrap();
    let cert_file = cert_path.to_str().unwrap();

    let disabled = entra::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &entra::probes(&disabled, Scope::Installation).await[0],
        ProbeId::EntraConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = entra::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &entra::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = entra::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &entra::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code, expected_setting) in [
        (
            vec![("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant)],
            "workspace_missing",
            "OPEN_COMPLIANCE_ENTRA_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind")],
            "tenant_id_missing",
            "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", "not-a-guid"),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            ],
            "credential_file_missing",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE", secret_file),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE", cert_file),
            ],
            "multiple_credential_files",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
        ),
    ] {
        let setup = entra::load_with(&policy, true, lookup(&settings));
        let probes = entra::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::EntraConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let secret_setup = entra::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE", secret_file),
        ]),
    );
    assert_probe(
        &entra::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "  \n").unwrap();
    assert_probe(
        &entra::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "entra-fixture-secret\n").unwrap();
    assert_probe(
        &entra::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Ok,
        "client_secret_configured",
    );
    assert_probe(
        &entra::probes(&secret_setup, Scope::Workspace("other")).await[0],
        ProbeId::EntraConnection,
        Status::Skipped,
        "not_enabled",
    );

    let cert_setup = entra::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE", cert_file),
        ]),
    );
    assert_probe(
        &entra::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_certificate_unreadable",
    );
    let (_, ec_pem) = ec_certificate_pem();
    std::fs::write(&cert_path, ec_pem).unwrap();
    assert_probe(
        &entra::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_certificate_not_rsa",
    );
    std::fs::write(&cert_path, rsa_certificate_pem()).unwrap();
    assert_probe(
        &entra::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Ok,
        "client_certificate_configured",
    );

    // Retired OPEN_COMPLIANCE_ENTRA_ACCOUNTS never fails readiness: valid or malformed values emit
    // a Warning (ready == true) naming only the setting, never echoing the value.
    for retired_value in [account, "not-a-guid-secret-token", " , "] {
        let with_secret = entra::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", retired_value),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE", secret_file),
            ]),
        );
        let probes = entra::probes(&with_secret, Scope::Workspace("northwind")).await;
        assert_probe(
            &probes[0],
            ProbeId::EntraConnection,
            Status::Warning,
            "retired_accounts_setting",
        );
        let hint = probes[0].hint.unwrap();
        assert!(hint.contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"), "{hint}");
        assert!(
            hint.contains("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE"),
            "{hint}"
        );
        assert!(!hint.contains(retired_value), "{hint}");
        assert!(Report::new(probes).ready);
        assert_probe(
            &entra::probes(&with_secret, Scope::Workspace("other")).await[0],
            ProbeId::EntraConnection,
            Status::Skipped,
            "not_enabled",
        );

        let with_cert = entra::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", retired_value),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE", cert_file),
            ]),
        );
        let cert_probes = entra::probes(&with_cert, Scope::Workspace("northwind")).await;
        assert_probe(
            &cert_probes[0],
            ProbeId::EntraConnection,
            Status::Warning,
            "retired_accounts_setting",
        );
        let cert_hint = cert_probes[0].hint.unwrap();
        assert!(
            cert_hint.contains("OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE"),
            "{cert_hint}"
        );
        assert!(Report::new(cert_probes).ready);
    }

    // Credential failures still take precedence over the retired accounts warning.
    let missing_secret = directory.path().join("missing-entra-secret");
    let unreadable_with_retired = entra::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", account),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            (
                "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
                missing_secret.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &entra::probes(&unreadable_with_retired, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_secret_unreadable",
    );

    // Empty "" counts as unset, both alongside active settings and standalone.
    let empty_with_secret = entra::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", ""),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE", secret_file),
        ]),
    );
    assert_probe(
        &entra::probes(&empty_with_secret, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Ok,
        "client_secret_configured",
    );
    let empty_standalone = entra::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", "")]),
    );
    assert_probe(
        &entra::probes(&empty_standalone, Scope::Installation).await[0],
        ProbeId::EntraConnection,
        Status::Skipped,
        "not_enabled",
    );

    // Standalone OPEN_COMPLIANCE_ENTRA_ACCOUNTS (valid or malformed, even in public demo or
    // without OIDC): Installation warns without failing readiness; Workspace stays Skipped.
    for (p, oidc, standalone_value) in [
        (&policy, true, account),
        (&policy, true, "not-a-guid-standalone-token"),
        (&policy, false, "not-a-guid-no-oidc"),
        (&demo, true, "not-a-guid-public-demo"),
    ] {
        let standalone = entra::load_with(
            p,
            oidc,
            lookup(&[("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", standalone_value)]),
        );
        let install_probes = entra::probes(&standalone, Scope::Installation).await;
        assert_probe(
            &install_probes[0],
            ProbeId::EntraConnection,
            Status::Warning,
            "retired_accounts_setting",
        );
        let hint = install_probes[0].hint.unwrap();
        assert!(hint.contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"), "{hint}");
        assert!(!hint.contains(standalone_value), "{hint}");
        assert!(Report::new(install_probes).ready);
        assert_probe(
            &entra::probes(&standalone, Scope::Workspace("northwind")).await[0],
            ProbeId::EntraConnection,
            Status::Skipped,
            "not_enabled",
        );
    }
}

#[tokio::test]
async fn okta_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("okta-key.pem");
    let key_file = key_path.to_str().unwrap();

    let disabled = okta::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &okta::probes(&disabled, Scope::Installation).await[0],
        ProbeId::OktaConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = okta::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &okta::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::OktaConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = okta::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &okta::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::OktaConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code, expected_setting) in [
        (
            vec![("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com")],
            "workspace_missing",
            "OPEN_COMPLIANCE_OKTA_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind")],
            "org_url_missing",
            "OPEN_COMPLIANCE_OKTA_ORG_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_OKTA_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
                ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
            ],
            "private_key_file_missing",
            "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
                ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
                ("OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE", key_file),
                ("OPEN_COMPLIANCE_OKTA_KEY_ID", "bad key id"),
            ],
            "invalid_key_id",
            "OPEN_COMPLIANCE_OKTA_KEY_ID",
        ),
    ] {
        let setup = okta::load_with(&policy, true, lookup(&settings));
        let probes = okta::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::OktaConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let configured = okta::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
            ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
            ("OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE", key_file),
            ("OPEN_COMPLIANCE_OKTA_KEY_ID", "northwind-key-1"),
        ]),
    );
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OktaConnection,
        Status::Failed,
        "private_key_unreadable",
    );
    std::fs::write(&key_path, "not a pem key").unwrap();
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OktaConnection,
        Status::Failed,
        "private_key_unreadable",
    );
    std::fs::write(&key_path, private_key()).unwrap();
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OktaConnection,
        Status::Ok,
        "configured",
    );
    let (ec_key_pem, _) = ec_certificate_pem();
    std::fs::write(&key_path, ec_key_pem).unwrap();
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OktaConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::OktaConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn jumpcloud_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    use open_compliance_core::server_secret::EncryptionSecret;

    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("jumpcloud-api-key");
    let key_file = key_path.to_str().unwrap();
    let secret_ok = || Ok(Some(EncryptionSecret::from_bytes(&[7; 32])));
    let secret_none = || Ok(None);

    let disabled = jumpcloud::load_with(&policy, true, lookup(&[]), secret_ok);
    assert_probe(
        &jumpcloud::probes(&disabled, Scope::Installation).await[0],
        ProbeId::JumpcloudConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = jumpcloud::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind")]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = jumpcloud::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind")]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, use_secret, expected_code, expected_setting) in [
        (
            vec![("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file)],
            true,
            "workspace_missing",
            "OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind")],
            true,
            "api_key_file_missing",
            "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file),
                ("OPEN_COMPLIANCE_JUMPCLOUD_REGION", "ap"),
            ],
            true,
            "invalid_region",
            "OPEN_COMPLIANCE_JUMPCLOUD_REGION",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file),
            ],
            false,
            "encryption_secret_missing",
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
        ),
    ] {
        let setup = if use_secret {
            jumpcloud::load_with(&policy, true, lookup(&settings), secret_ok)
        } else {
            jumpcloud::load_with(&policy, true, lookup(&settings), secret_none)
        };
        let probes = jumpcloud::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::JumpcloudConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let missing_key_file = jumpcloud::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind")]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&missing_key_file, Scope::Workspace("other")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Skipped,
        "not_enabled",
    );

    let unreadable_secret = jumpcloud::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file),
        ]),
        || {
            Err(io::Error::other(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is invalid",
            ))
        },
    );
    assert_probe(
        &jumpcloud::probes(&unreadable_secret, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "encryption_secret_missing",
    );

    let configured = jumpcloud::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file),
            ("OPEN_COMPLIANCE_JUMPCLOUD_REGION", "eu"),
        ]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    std::fs::write(&key_path, "   \n").unwrap();
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    std::fs::write(&key_path, "bad key with spaces\n").unwrap();
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    std::fs::write(&key_path, "bad\x00key\n").unwrap();
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    let directory_as_key = jumpcloud::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
                directory.path().to_str().unwrap(),
            ),
        ]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&directory_as_key, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    let sentinel = "jc-setup-check-sentinel-must-never-leak";
    let bad_sentinel = "jc-setup-check-bad-sentinel\nsecond-line";
    std::fs::write(&key_path, format!("{sentinel}\n")).unwrap();
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = async {
        let ready = jumpcloud::probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(
            &ready[0],
            ProbeId::JumpcloudConnection,
            Status::Ok,
            "configured",
        );
        assert!(
            ready[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE")
        );
        std::fs::write(&key_path, bad_sentinel).unwrap();
        let bad = jumpcloud::probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(
            &bad[0],
            ProbeId::JumpcloudConnection,
            Status::Failed,
            "api_key_unreadable",
        );
        let mut all = ready;
        all.extend(bad);
        serde_json::to_string(&Report::new(all)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in [sentinel, "jc-setup-check-bad-sentinel"] {
        assert!(
            !output.contains(secret),
            "probe output leaked a JumpCloud key"
        );
        assert!(!logs.contains(secret), "a log line leaked a JumpCloud key");
    }

    std::fs::write(&key_path, format!("{sentinel}\n")).unwrap();
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn rippling_entra_and_okta_probes_never_leak_secrets_to_output_or_logs() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let rippling_secret = "rippling-sentinel-token-must-never-appear";
    let rippling_bad_secret = "rippling-bad-sentinel\nsecond-line";
    let entra_secret = "entra-sentinel-client-secret-must-never-appear";
    let okta_key_pem = String::from_utf8(private_key()).unwrap();
    let okta_bad_secret = "okta-invalid-key-sentinel-must-never-appear";
    let entra_cert_pem = rsa_certificate_pem();

    let rippling_file = directory.path().join("rippling-token");
    let entra_secret_file = directory.path().join("entra-secret");
    let entra_cert_file = directory.path().join("entra-cert.pem");
    let okta_key_file = directory.path().join("okta-key.pem");
    std::fs::write(&rippling_file, rippling_secret).unwrap();
    std::fs::write(&entra_secret_file, entra_secret).unwrap();
    std::fs::write(&entra_cert_file, &entra_cert_pem).unwrap();
    std::fs::write(&okta_key_file, &okta_key_pem).unwrap();

    let mut secrets: Vec<&str> = vec![
        rippling_secret,
        "rippling-bad-sentinel",
        entra_secret,
        okta_bad_secret,
    ];
    secrets.extend(
        okta_key_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty()),
    );
    secrets.extend(
        entra_cert_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty()),
    );

    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = async {
        let mut all = Vec::new();
        let rippling_setup = rippling::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                    rippling_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(rippling::probes(&rippling_setup, Scope::Installation).await);
        std::fs::write(&rippling_file, rippling_bad_secret).unwrap();
        all.extend(rippling::probes(&rippling_setup, Scope::Installation).await);

        let entra_secret_setup = entra::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_ACCOUNTS",
                    "33333333-3333-3333-3333-333333333333",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
                    entra_secret_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(entra::probes(&entra_secret_setup, Scope::Installation).await);

        let entra_cert_setup = entra::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_ACCOUNTS",
                    "33333333-3333-3333-3333-333333333333",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
                    entra_cert_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(entra::probes(&entra_cert_setup, Scope::Installation).await);

        let okta_setup = okta::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
                ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
                (
                    "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
                    okta_key_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(okta::probes(&okta_setup, Scope::Installation).await);
        std::fs::write(&okta_key_file, okta_bad_secret).unwrap();
        all.extend(okta::probes(&okta_setup, Scope::Installation).await);
        serde_json::to_string(&Report::new(all)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in secrets {
        assert!(!output.contains(secret), "probe output leaked a secret");
        assert!(!logs.contains(secret), "a log line leaked a secret");
    }
}

#[test]
fn compose_forwards_rippling_entra_and_okta_settings_with_secret_overlays() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |file: &str| {
        std::fs::read_to_string(root.join(file)).unwrap_or_else(|error| panic!("{file}: {error}"))
    };
    let compose = read("compose.yaml");
    for setting in [
        "OPEN_COMPLIANCE_ENTRA_WORKSPACE",
        "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
        "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
        "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
        "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
        "OPEN_COMPLIANCE_ENTRA_ACCOUNTS",
        "OPEN_COMPLIANCE_OKTA_WORKSPACE",
        "OPEN_COMPLIANCE_OKTA_ORG_URL",
        "OPEN_COMPLIANCE_OKTA_CLIENT_ID",
        "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
        "OPEN_COMPLIANCE_OKTA_KEY_ID",
        "OPEN_COMPLIANCE_RIPPLING_WORKSPACE",
        "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
    ] {
        assert!(
            compose
                .lines()
                .any(|line| line.trim_start().starts_with(&format!("{setting}:"))),
            "compose.yaml does not forward {setting}"
        );
    }
    for retired in [
        "OPEN_COMPLIANCE_RIPPLING_PLATFORMS",
        "OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC",
    ] {
        assert!(
            !compose.contains(retired),
            "compose.yaml must not forward retired setting {retired}"
        );
    }
    for (overlay, setting, secret_path) in [
        (
            "compose.entra.yaml",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
            "/run/secrets/entra_client_secret",
        ),
        (
            "compose.entra-certificate.yaml",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
            "/run/secrets/entra_client_certificate",
        ),
        (
            "compose.okta.yaml",
            "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
            "/run/secrets/okta_private_key",
        ),
        (
            "compose.rippling.yaml",
            "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
            "/run/secrets/rippling_api_token",
        ),
    ] {
        let content = read(overlay);
        assert!(
            content.contains(&format!("{setting}: {secret_path}")),
            "{overlay} does not point {setting} at {secret_path}"
        );
        assert!(
            content.contains(&format!("${{{setting}:?")),
            "{overlay} does not mount host file from {setting}"
        );
    }

    let guide = read("docs/connector-setup.md");
    for expected in [
        "compose.entra.yaml",
        "compose.entra-certificate.yaml",
        "compose.okta.yaml",
        "compose.rippling.yaml",
        "Microsoft Entra ID connection",
        "Okta connection",
        "Rippling connection",
    ] {
        assert!(
            guide.contains(expected),
            "docs/connector-setup.md does not document {expected}"
        );
    }
    for retired in [
        "OPEN_COMPLIANCE_RIPPLING_PLATFORMS",
        "OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC",
    ] {
        assert!(
            !guide.contains(retired),
            "docs/connector-setup.md still mentions retired setting {retired}"
        );
    }
}

// ---- Microsoft Intune and Jamf Pro ----

#[tokio::test]
async fn intune_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let tenant = "11111111-1111-1111-1111-111111111111";
    let client = "22222222-2222-2222-2222-222222222222";
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("intune-secret");
    let cert_path = directory.path().join("intune-cert.pem");
    let secret_file = secret_path.to_str().unwrap();
    let cert_file = cert_path.to_str().unwrap();

    let disabled = intune::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &intune::probes(&disabled, Scope::Installation).await[0],
        ProbeId::IntuneConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = intune::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &intune::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = intune::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &intune::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code, expected_setting) in [
        (
            vec![("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant)],
            "workspace_missing",
            "OPEN_COMPLIANCE_INTUNE_WORKSPACE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ],
            "workspace_missing",
            "OPEN_COMPLIANCE_INTUNE_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind")],
            "tenant_id_missing",
            "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", "not-a-guid"),
            ],
            "tenant_id_missing",
            "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
            ],
            "credential_file_missing",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE", secret_file),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE", cert_file),
            ],
            "multiple_credential_files",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE", "   "),
            ],
            "client_secret_file_missing",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE", "   "),
            ],
            "client_certificate_file_missing",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
        ),
    ] {
        let setup = intune::load_with(&policy, true, lookup(&settings));
        let probes = intune::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::IntuneConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let other_workspace_invalid = intune::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &intune::probes(&other_workspace_invalid, Scope::Workspace("other")).await[0],
        ProbeId::IntuneConnection,
        Status::Skipped,
        "not_enabled",
    );

    let secret_setup = intune::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE", secret_file),
        ]),
    );
    assert_probe(
        &intune::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "  \n").unwrap();
    assert_probe(
        &intune::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "intune-fixture-secret\n").unwrap();
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::read_to_string(&secret_path).is_ok();
    let unreadable = intune::probes(&secret_setup, Scope::Workspace("northwind")).await;
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    if !readable_anyway {
        assert_probe(
            &unreadable[0],
            ProbeId::IntuneConnection,
            Status::Failed,
            "client_secret_unreadable",
        );
    }
    let ready_secret = intune::probes(&secret_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready_secret[0],
        ProbeId::IntuneConnection,
        Status::Ok,
        "client_secret_configured",
    );
    assert!(
        ready_secret[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE")
    );
    assert_probe(
        &intune::probes(&secret_setup, Scope::Workspace("other")).await[0],
        ProbeId::IntuneConnection,
        Status::Skipped,
        "not_enabled",
    );

    let cert_setup = intune::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE", cert_file),
        ]),
    );
    assert_probe(
        &intune::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_certificate_unreadable",
    );
    std::fs::write(&cert_path, "not a pem certificate").unwrap();
    assert_probe(
        &intune::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_certificate_unreadable",
    );
    let (_, ec_pem) = ec_certificate_pem();
    std::fs::write(&cert_path, ec_pem).unwrap();
    assert_probe(
        &intune::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_certificate_not_rsa",
    );
    std::fs::write(&cert_path, rsa_certificate_pem()).unwrap();
    let ready_cert = intune::probes(&cert_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready_cert[0],
        ProbeId::IntuneConnection,
        Status::Ok,
        "client_certificate_configured",
    );
    assert!(
        ready_cert[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE")
    );
    assert_probe(
        &intune::probes(&cert_setup, Scope::Workspace("other")).await[0],
        ProbeId::IntuneConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn jamf_pro_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("jamf-pro-secret");
    let secret_file = secret_path.to_str().unwrap();

    let disabled = jamf_pro::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &jamf_pro::probes(&disabled, Scope::Installation).await[0],
        ProbeId::JamfProConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = jamf_pro::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jamf_pro::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = jamf_pro::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jamf_pro::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code, expected_setting) in [
        (
            vec![(
                "OPEN_COMPLIANCE_JAMF_PRO_URL",
                "https://northwind.jamfcloud.com",
            )],
            "workspace_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "demo"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
            ],
            "workspace_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind")],
            "server_url_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "http://northwind.jamfcloud.com",
                ),
            ],
            "server_url_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_JAMF_PRO_URL", "https://127.0.0.1:8443"),
            ],
            "server_url_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com/api",
                ),
            ],
            "server_url_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
                ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
            ],
            "client_secret_file_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
        ),
    ] {
        let setup = jamf_pro::load_with(&policy, true, lookup(&settings));
        let probes = jamf_pro::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::JamfProConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let other_workspace_invalid = jamf_pro::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jamf_pro::probes(&other_workspace_invalid, Scope::Workspace("other")).await[0],
        ProbeId::JamfProConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = jamf_pro::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_JAMF_PRO_URL",
                "https://jamf.northwind.example:8443",
            ),
            ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
            ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE", secret_file),
        ]),
    );
    assert_probe(
        &jamf_pro::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "   \n").unwrap();
    assert_probe(
        &jamf_pro::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "bad\nsecret").unwrap();
    assert_probe(
        &jamf_pro::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "jamf-fixture-secret\n").unwrap();
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::read_to_string(&secret_path).is_ok();
    let unreadable = jamf_pro::probes(&configured, Scope::Workspace("northwind")).await;
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    if !readable_anyway {
        assert_probe(
            &unreadable[0],
            ProbeId::JamfProConnection,
            Status::Failed,
            "client_secret_unreadable",
        );
    }
    let ready = jamf_pro::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::JamfProConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE")
    );
    assert_probe(
        &jamf_pro::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::JamfProConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn intune_and_jamf_pro_probes_never_leak_secrets_to_output_or_logs() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let intune_secret = "intune-sentinel-client-secret-must-never-appear";
    let intune_cert_pem = rsa_certificate_pem();
    let jamf_secret = "jamf-sentinel-client-secret-must-never-appear";
    let jamf_bad_secret = "jamf-bad-sentinel\nsecond-line";

    let intune_secret_file = directory.path().join("intune-secret");
    let intune_cert_file = directory.path().join("intune-cert.pem");
    let jamf_secret_file = directory.path().join("jamf-secret");
    std::fs::write(&intune_secret_file, intune_secret).unwrap();
    std::fs::write(&intune_cert_file, &intune_cert_pem).unwrap();
    std::fs::write(&jamf_secret_file, jamf_secret).unwrap();

    let mut secrets: Vec<&str> = vec![intune_secret, jamf_secret, "jamf-bad-sentinel"];
    secrets.extend(
        intune_cert_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty()),
    );

    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = async {
        let mut all = Vec::new();
        let intune_secret_setup = intune::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
                    intune_secret_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(intune::probes(&intune_secret_setup, Scope::Installation).await);

        let intune_cert_setup = intune::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
                    intune_cert_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(intune::probes(&intune_cert_setup, Scope::Installation).await);

        let jamf_setup = jamf_pro::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
                ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
                    jamf_secret_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(jamf_pro::probes(&jamf_setup, Scope::Installation).await);
        std::fs::write(&jamf_secret_file, jamf_bad_secret).unwrap();
        all.extend(jamf_pro::probes(&jamf_setup, Scope::Installation).await);
        serde_json::to_string(&Report::new(all)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in secrets {
        assert!(!output.contains(secret), "probe output leaked a secret");
        assert!(!logs.contains(secret), "a log line leaked a secret");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn intune_and_jamf_pro_workspace_probes_check_existence_and_scope() {
    let pool = scratch_pool().await;
    let existing = workspace_with(&pool, "operator").await;
    let missing = crate::access::random_token().unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let intune_file = directory.path().join("intune-secret");
    let jamf_file = directory.path().join("jamf-secret");
    std::fs::write(&intune_file, "intune-workspace-probe-secret\n").unwrap();
    std::fs::write(&jamf_file, "jamf-workspace-probe-secret\n").unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: Setup::Disabled,
        google: Setup::Disabled,
        google_cloud: Setup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: Setup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: intune::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
                    intune_file.to_str().unwrap(),
                ),
            ]),
        ),
        jamf_pro: jamf_pro::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
                ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
                    jamf_file.to_str().unwrap(),
                ),
            ]),
        ),
        kandji: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
        onepassword: ConnectorSetup::Disabled,
        pagerduty: ConnectorSetup::Disabled,
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 2);
    assert_probe(
        &present[0],
        ProbeId::IntuneWorkspace,
        Status::Ok,
        "workspace_exists",
    );
    assert_probe(
        &present[1],
        ProbeId::JamfProWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 2);
    assert_probe(
        &absent[0],
        ProbeId::IntuneWorkspace,
        Status::Failed,
        "workspace_missing",
    );
    assert_probe(
        &absent[1],
        ProbeId::JamfProWorkspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 2);
    assert_probe(
        &no_db[0],
        ProbeId::IntuneWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
    assert_probe(
        &no_db[1],
        ProbeId::JamfProWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
}

#[test]
fn compose_forwards_intune_and_jamf_pro_settings_with_secret_overlays() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |file: &str| {
        std::fs::read_to_string(root.join(file)).unwrap_or_else(|error| panic!("{file}: {error}"))
    };
    let compose = read("compose.yaml");
    let app_section = compose
        .split_once("\n  db:")
        .expect("compose.yaml defines app before db")
        .0;
    for setting in crate::intune::SETTINGS
        .iter()
        .chain(crate::jamf_pro::SETTINGS.iter())
        .chain(crate::kandji::SETTINGS.iter())
    {
        assert!(
            app_section
                .lines()
                .any(|line| line.trim_start().starts_with(&format!("{setting}:"))),
            "compose.yaml app service does not forward {setting}"
        );
    }

    // Docker Compose top-level `secrets:` mounts host files read-only at `/run/secrets/<name>`
    // (https://docs.docker.com/reference/compose-file/secrets/).
    for (overlay, setting, secret_name, secret_path) in [
        (
            "compose.intune.yaml",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
            "intune_client_secret",
            "/run/secrets/intune_client_secret",
        ),
        (
            "compose.intune-certificate.yaml",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
            "intune_client_certificate",
            "/run/secrets/intune_client_certificate",
        ),
        (
            "compose.jamf-pro.yaml",
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
            "jamf_pro_client_secret",
            "/run/secrets/jamf_pro_client_secret",
        ),
        (
            "compose.kandji.yaml",
            "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
            "kandji_api_token",
            "/run/secrets/kandji_api_token",
        ),
    ] {
        let content = read(overlay);
        assert!(
            content.contains(&format!("{setting}: {secret_path}")),
            "{overlay} does not point {setting} at {secret_path}"
        );
        assert!(
            content
                .lines()
                .any(|line| line.trim() == format!("- {secret_name}")),
            "{overlay} does not attach secret {secret_name} to the app service"
        );
        assert!(
            content
                .lines()
                .any(|line| line.trim() == format!("{secret_name}:")),
            "{overlay} does not define top-level secret {secret_name}"
        );
        assert!(
            content.contains(&format!("${{{setting}:?")),
            "{overlay} does not mount host file from {setting}"
        );
    }
}

#[test]
fn compose_forwards_platform_connectors_settings_with_secret_overlays() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |file: &str| {
        std::fs::read_to_string(root.join(file)).unwrap_or_else(|error| panic!("{file}: {error}"))
    };
    let compose = read("compose.yaml");
    for setting in [
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE",
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE",
        "OPEN_COMPLIANCE_RENDER_WORKSPACE",
        "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
        "OPEN_COMPLIANCE_RENDER_ORG_ID",
        "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
        "OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE",
        "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE",
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE",
        "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID",
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID",
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE",
    ] {
        assert!(
            compose
                .lines()
                .any(|line| line.trim_start().starts_with(&format!("{setting}:"))),
            "compose.yaml does not forward {setting}"
        );
    }
    for (overlay, setting, secret_path) in [
        (
            "compose.heroku.yaml",
            "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE",
            "/run/secrets/heroku_api_token",
        ),
        (
            "compose.render.yaml",
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            "/run/secrets/render_api_token",
        ),
        (
            "compose.digitalocean.yaml",
            "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE",
            "/run/secrets/digitalocean_api_token",
        ),
        (
            "compose.mongodb-atlas.yaml",
            "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE",
            "/run/secrets/mongodb_atlas_client_secret",
        ),
    ] {
        let content = read(overlay);
        assert!(
            content.contains(&format!("{setting}: {secret_path}")),
            "{overlay} does not point {setting} at {secret_path}"
        );
        assert!(
            content.contains(&format!("${{{setting}:?")),
            "{overlay} does not mount host file from {setting}"
        );
    }
    let guide = read("docs/connector-setup.md");
    for expected in [
        "compose.heroku.yaml",
        "compose.render.yaml",
        "compose.digitalocean.yaml",
        "compose.mongodb-atlas.yaml",
    ] {
        assert!(
            guide.contains(expected),
            "docs/connector-setup.md does not document {expected}"
        );
    }
}

#[tokio::test]
async fn platform_connector_live_probes_check_settings_fakes_isolation_and_secret_redaction() {
    use crate::server_secret::EncryptionSecret;
    use std::sync::atomic::{AtomicU16, Ordering};

    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let heroku_file = dir.path().join("heroku-token");
    let render_file = dir.path().join("render-token");
    let do_file = dir.path().join("do-token");
    let atlas_file = dir.path().join("atlas-secret");

    let heroku_secret = "heroku-probe-sentinel-never-print";
    let render_secret = "rnd_probe-sentinel-never-print";
    let do_secret = "dop_v1_probe-sentinel-never-print";
    let atlas_secret = "atlas-probe-sentinel-never-print";

    std::fs::write(&heroku_file, format!("{heroku_secret}\n")).unwrap();
    std::fs::write(&render_file, format!("{render_secret}\n")).unwrap();
    std::fs::write(&do_file, format!("{do_secret}\n")).unwrap();
    std::fs::write(&atlas_file, format!("{atlas_secret}\n")).unwrap();

    let enc = || Ok(Some(EncryptionSecret::from_bytes(&[7; 32])));
    let no_enc = || Ok(None);

    // Refusal classification on missing settings, demo mode, shared OIDC, and missing encryption secret.
    let ws_only: &[(&str, &str)] = &[
        ("OPEN_COMPLIANCE_HEROKU_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE", "northwind"),
    ];
    let lookup_ws_only = |key: &str| {
        ws_only
            .iter()
            .find_map(|(name, value)| (*name == key).then(|| (*value).to_owned()))
    };
    let h_demo = heroku::load_with(&demo_policy, true, &lookup_ws_only, enc);
    assert_probe(
        &heroku::probes(&h_demo, Scope::Installation, false).await[0],
        ProbeId::HerokuConnection,
        Status::Failed,
        "public_demo",
    );
    let r_noidc = render::load_with(&policy, false, &lookup_ws_only, enc);
    assert_probe(
        &render::probes(&r_noidc, Scope::Installation, false).await[0],
        ProbeId::RenderConnection,
        Status::Failed,
        "shared_sign_in_required",
    );
    let d_missing = digitalocean::load_with(&policy, true, &lookup_ws_only, enc);
    assert_probe(
        &digitalocean::probes(&d_missing, Scope::Installation, false).await[0],
        ProbeId::DigitaloceanConnection,
        Status::Failed,
        "token_file_missing",
    );
    let a_missing = mongodb_atlas::load_with(&policy, true, &lookup_ws_only, enc);
    assert_probe(
        &mongodb_atlas::probes(&a_missing, Scope::Installation, false).await[0],
        ProbeId::MongodbAtlasConnection,
        Status::Failed,
        "client_secret_file_missing",
    );
    let heroku_file_str = heroku_file.to_str().unwrap().to_owned();
    let lookup_heroku_no_enc = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(heroku_file_str.clone()),
        _ => None,
    };
    let h_no_enc = heroku::load_with(&policy, true, &lookup_heroku_no_enc, no_enc);
    assert_probe(
        &heroku::probes(&h_no_enc, Scope::Installation, false).await[0],
        ProbeId::HerokuConnection,
        Status::Failed,
        "encryption_secret_missing",
    );

    // Live probes against local mock servers: healthy (200), refused (401), unreachable (503),
    // unreadable file, workspace isolation, and secret non-leakage.
    let status_code = Arc::new(AtomicU16::new(200));
    let sc = status_code.clone();
    let server = serve(Router::new().fallback(move |req: axum::extract::Request| {
        let code = StatusCode::from_u16(sc.load(Ordering::SeqCst)).unwrap();
        async move {
            if code != StatusCode::OK {
                return code.into_response();
            }
            match req.uri().path() {
                "/account" => Json(json!({
                    "id": "acc-probe-1",
                    "email": "ops@example.test",
                    "name": "Probe Org"
                }))
                .into_response(),
                "/apps" => Json(json!([])).into_response(),
                "/v1/owners" => Json(json!([{
                    "cursor": "c1",
                    "owner": { "id": "tea-probe-1", "name": "Probe Team", "type": "team" }
                }]))
                .into_response(),
                "/v2/account" => Json(json!({
                    "account": {
                        "uuid": "acc-probe-1",
                        "email": "ops@example.test",
                        "status": "active",
                        "team": { "uuid": "team-probe-1", "name": "Probe Team" }
                    }
                }))
                .into_response(),
                "/api/oauth/token" => Json(json!({
                    "access_token": "bearer-probe-token",
                    "token_type": "Bearer",
                    "expires_in": 3600
                }))
                .into_response(),
                "/api/atlas/v2/orgs/507f1f77bcf86cd799439011" => Json(json!({
                    "id": "507f1f77bcf86cd799439011",
                    "name": "Probe Atlas Org"
                }))
                .into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    }))
    .await;
    let origin = Url::parse(&format!("http://{}", server.address)).unwrap();

    let h_cfg = ConnectorSetup::Ready(crate::heroku_connector::Config::fixture(
        "northwind",
        origin.clone(),
        heroku_file.clone(),
    ));
    let r_cfg = ConnectorSetup::Ready(crate::render_connector::Config::fixture(
        "northwind",
        origin.clone(),
        render_file.clone(),
        None,
        None,
    ));
    let d_cfg = ConnectorSetup::Ready(crate::digitalocean_connector::Config::fixture(
        "northwind",
        origin.clone(),
        do_file.clone(),
    ));
    let a_cfg = ConnectorSetup::Ready(crate::mongodb_atlas_connector::Config::fixture(
        "northwind",
        origin.clone(),
        Some("507f1f77bcf86cd799439011"),
        Some("sa-probe-client"),
        atlas_file.clone(),
    ));
    let a_file_only_cfg = ConnectorSetup::Ready(crate::mongodb_atlas_connector::Config::fixture(
        "northwind",
        origin,
        None,
        None,
        atlas_file.clone(),
    ));

    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let serialized = async {
        let mut collected = Vec::new();

        // Paused restored installation -> Skipped(collection_paused) without calling upstream
        assert_probe(
            &heroku::probes(&h_cfg, Scope::Workspace("northwind"), true).await[0],
            ProbeId::HerokuConnection,
            Status::Skipped,
            "collection_paused",
        );
        assert_probe(
            &render::probes(&r_cfg, Scope::Workspace("northwind"), true).await[0],
            ProbeId::RenderConnection,
            Status::Skipped,
            "collection_paused",
        );
        assert_probe(
            &digitalocean::probes(&d_cfg, Scope::Workspace("northwind"), true).await[0],
            ProbeId::DigitaloceanConnection,
            Status::Skipped,
            "collection_paused",
        );
        assert_probe(
            &mongodb_atlas::probes(&a_cfg, Scope::Workspace("northwind"), true).await[0],
            ProbeId::MongodbAtlasConnection,
            Status::Skipped,
            "collection_paused",
        );

        // 200 -> Verified (and Configured for Atlas without env client_id)
        status_code.store(200, Ordering::SeqCst);
        let hp = heroku::probes(&h_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(&hp[0], ProbeId::HerokuConnection, Status::Ok, "verified");
        let rp = render::probes(&r_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(&rp[0], ProbeId::RenderConnection, Status::Ok, "verified");
        let dp = digitalocean::probes(&d_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(
            &dp[0],
            ProbeId::DigitaloceanConnection,
            Status::Ok,
            "verified",
        );
        let ap = mongodb_atlas::probes(&a_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(
            &ap[0],
            ProbeId::MongodbAtlasConnection,
            Status::Ok,
            "verified",
        );
        let ap_conf =
            mongodb_atlas::probes(&a_file_only_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(
            &ap_conf[0],
            ProbeId::MongodbAtlasConnection,
            Status::Ok,
            "configured",
        );
        collected.extend(hp);
        collected.extend(rp);
        collected.extend(dp);
        collected.extend(ap);
        collected.extend(ap_conf);

        // Other workspace -> Skipped
        assert_probe(
            &heroku::probes(&h_cfg, Scope::Workspace("other"), false).await[0],
            ProbeId::HerokuConnection,
            Status::Skipped,
            "not_enabled",
        );
        assert_probe(
            &render::probes(&r_cfg, Scope::Workspace("other"), false).await[0],
            ProbeId::RenderConnection,
            Status::Skipped,
            "not_enabled",
        );
        assert_probe(
            &digitalocean::probes(&d_cfg, Scope::Workspace("other"), false).await[0],
            ProbeId::DigitaloceanConnection,
            Status::Skipped,
            "not_enabled",
        );
        assert_probe(
            &mongodb_atlas::probes(&a_cfg, Scope::Workspace("other"), false).await[0],
            ProbeId::MongodbAtlasConnection,
            Status::Skipped,
            "not_enabled",
        );

        // 401 -> credential_refused
        status_code.store(401, Ordering::SeqCst);
        for (probe, id) in [
            (
                heroku::probes(&h_cfg, Scope::Installation, false)
                    .await
                    .remove(0),
                ProbeId::HerokuConnection,
            ),
            (
                render::probes(&r_cfg, Scope::Installation, false)
                    .await
                    .remove(0),
                ProbeId::RenderConnection,
            ),
            (
                digitalocean::probes(&d_cfg, Scope::Installation, false)
                    .await
                    .remove(0),
                ProbeId::DigitaloceanConnection,
            ),
            (
                mongodb_atlas::probes(&a_cfg, Scope::Installation, false)
                    .await
                    .remove(0),
                ProbeId::MongodbAtlasConnection,
            ),
        ] {
            assert_probe(&probe, id, Status::Failed, "credential_refused");
            collected.push(probe);
        }

        // 503 -> *_unreachable
        status_code.store(503, Ordering::SeqCst);
        assert_probe(
            &heroku::probes(&h_cfg, Scope::Installation, false).await[0],
            ProbeId::HerokuConnection,
            Status::Failed,
            "heroku_unreachable",
        );
        assert_probe(
            &render::probes(&r_cfg, Scope::Installation, false).await[0],
            ProbeId::RenderConnection,
            Status::Failed,
            "render_unreachable",
        );
        assert_probe(
            &digitalocean::probes(&d_cfg, Scope::Installation, false).await[0],
            ProbeId::DigitaloceanConnection,
            Status::Failed,
            "digitalocean_unreachable",
        );
        assert_probe(
            &mongodb_atlas::probes(&a_cfg, Scope::Installation, false).await[0],
            ProbeId::MongodbAtlasConnection,
            Status::Failed,
            "mongodb_atlas_unreachable",
        );

        // Missing file after startup -> token_unreadable / client_secret_unreadable
        std::fs::remove_file(&heroku_file).unwrap();
        std::fs::remove_file(&render_file).unwrap();
        std::fs::remove_file(&do_file).unwrap();
        std::fs::remove_file(&atlas_file).unwrap();
        assert_probe(
            &heroku::probes(&h_cfg, Scope::Installation, false).await[0],
            ProbeId::HerokuConnection,
            Status::Failed,
            "token_unreadable",
        );
        assert_probe(
            &render::probes(&r_cfg, Scope::Installation, false).await[0],
            ProbeId::RenderConnection,
            Status::Failed,
            "token_unreadable",
        );
        assert_probe(
            &digitalocean::probes(&d_cfg, Scope::Installation, false).await[0],
            ProbeId::DigitaloceanConnection,
            Status::Failed,
            "token_unreadable",
        );
        assert_probe(
            &mongodb_atlas::probes(&a_cfg, Scope::Installation, false).await[0],
            ProbeId::MongodbAtlasConnection,
            Status::Failed,
            "client_secret_unreadable",
        );

        serde_json::to_string(&Report::new(collected)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;

    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in [heroku_secret, render_secret, do_secret, atlas_secret] {
        assert!(!serialized.contains(secret), "probe output leaked a secret");
        assert!(!logs.contains(secret), "probe logs leaked a secret");
    }
}

#[tokio::test]
async fn heroku_probe_live_refuses_identity_only_token_lacking_read_scope() {
    let dir = tempfile::tempdir().unwrap();
    let heroku_file = dir.path().join("heroku-token");
    std::fs::write(&heroku_file, "heroku-identity-only-token\n").unwrap();

    let server = serve(
        Router::new().fallback(|req: axum::extract::Request| async move {
            match req.uri().path() {
                "/account" => Json(json!({
                    "id": "acc-probe-1",
                    "email": "ops@example.test",
                    "name": "Probe Org"
                }))
                .into_response(),
                "/apps" => (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "id": "forbidden",
                        "message": "The OAuth token does not have the required scope."
                    })),
                )
                    .into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }),
    )
    .await;
    let origin = Url::parse(&format!("http://{}", server.address)).unwrap();

    let cfg = ConnectorSetup::Ready(crate::heroku_connector::Config::fixture(
        "northwind",
        origin,
        heroku_file,
    ));
    let probes = heroku::probes(&cfg, Scope::Workspace("northwind"), false).await;
    assert_probe(
        &probes[0],
        ProbeId::HerokuConnection,
        Status::Failed,
        "credential_refused",
    );
}

#[tokio::test]
async fn code_host_connectors_validate_secret_files_managed_identity_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pat_file = dir.path().join("ado-pat");
    let bb_file = dir.path().join("bb-token");
    let gl_file = dir.path().join("gl-token");
    std::fs::write(&pat_file, "ado-pat-sentinel-123\n").unwrap();
    std::fs::write(&bb_file, "bb-token-sentinel-456\n").unwrap();
    std::fs::write(&gl_file, "glpat-sentinel-789\n").unwrap();
    let enc = || {
        Ok(Some(
            open_compliance_core::server_secret::EncryptionSecret::from_bytes(&[7u8; 32]),
        ))
    };
    let no_enc = || Ok(None);

    // Azure DevOps secretless managed identity works without OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE.
    let ado_mi = azure_devops::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY", "true"),
        ]),
        no_enc,
    );
    let mi_probes = azure_devops::probes(&ado_mi, Scope::Workspace("northwind")).await;
    assert_probe(
        &mi_probes[0],
        ProbeId::AzureDevopsConnection,
        Status::Ok,
        "managed_identity_configured",
    );
    let other_mi = azure_devops::probes(&ado_mi, Scope::Workspace("other")).await;
    assert_probe(
        &other_mi[0],
        ProbeId::AzureDevopsConnection,
        Status::Skipped,
        "not_enabled",
    );

    // File-based Azure DevOps PAT requires OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE.
    let ado_no_enc = azure_devops::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
                pat_file.to_str().unwrap(),
            ),
        ]),
        no_enc,
    );
    let ado_no_enc_probes = azure_devops::probes(&ado_no_enc, Scope::Installation).await;
    assert_probe(
        &ado_no_enc_probes[0],
        ProbeId::AzureDevopsConnection,
        Status::Failed,
        "encryption_secret_missing",
    );

    // Valid PAT + encryption secret -> ok.
    let ado_pat = azure_devops::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
                pat_file.to_str().unwrap(),
            ),
        ]),
        enc,
    );
    let ado_pat_probes = azure_devops::probes(&ado_pat, Scope::Workspace("northwind")).await;
    assert_probe(
        &ado_pat_probes[0],
        ProbeId::AzureDevopsConnection,
        Status::Ok,
        "pat_configured",
    );

    // Bitbucket & GitLab valid token files + encryption secret -> ok, and hidden from other workspaces.
    let bb = bitbucket::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
                bb_file.to_str().unwrap(),
            ),
        ]),
        enc,
    );
    assert_probe(
        &bitbucket::probes(&bb, Scope::Workspace("northwind")).await[0],
        ProbeId::BitbucketConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &bitbucket::probes(&bb, Scope::Workspace("other")).await[0],
        ProbeId::BitbucketConnection,
        Status::Skipped,
        "not_enabled",
    );

    let gl = gitlab::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
                gl_file.to_str().unwrap(),
            ),
        ]),
        enc,
    );
    assert_probe(
        &gitlab::probes(&gl, Scope::Workspace("northwind")).await[0],
        ProbeId::GitlabConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &gitlab::probes(&gl, Scope::Workspace("other")).await[0],
        ProbeId::GitlabConnection,
        Status::Skipped,
        "not_enabled",
    );

    // Removing the token file after startup makes live probes report unreadable.
    std::fs::remove_file(&bb_file).unwrap();
    std::fs::remove_file(&gl_file).unwrap();
    assert_probe(
        &bitbucket::probes(&bb, Scope::Installation).await[0],
        ProbeId::BitbucketConnection,
        Status::Failed,
        "token_unreadable",
    );
    assert_probe(
        &gitlab::probes(&gl, Scope::Installation).await[0],
        ProbeId::GitlabConnection,
        Status::Failed,
        "token_unreadable",
    );
}

#[tokio::test]
async fn crowdstrike_falcon_probe_reports_configured_missing_setting_unreadable_and_workspace_scope()
 {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("falcon-secret");
    let secret_file = secret_path.to_str().unwrap();

    // Disabled -> skipped not_enabled.
    let disabled = crowdstrike_falcon::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &crowdstrike_falcon::probes(&disabled, Scope::Installation).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Skipped,
        "not_enabled",
    );

    // Public demo and missing shared OIDC fail with clear codes.
    let public_demo = crowdstrike_falcon::load_with(
        &demo_policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &crowdstrike_falcon::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = crowdstrike_falcon::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &crowdstrike_falcon::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code) in [
        (
            vec![(
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                "https://api.crowdstrike.com",
            )],
            "workspace_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://evil.example",
                ),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    secret_file,
                ),
            ],
            "base_url_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://api.crowdstrike.com",
                ),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    secret_file,
                ),
            ],
            "client_id_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://api.crowdstrike.com",
                ),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
            ],
            "client_secret_file_missing",
        ),
    ] {
        let setup = crowdstrike_falcon::load_with(&policy, true, lookup(&settings));
        assert_probe(
            &crowdstrike_falcon::probes(&setup, Scope::Installation).await[0],
            ProbeId::CrowdstrikeFalconConnection,
            Status::Failed,
            expected_code,
        );
    }

    // Invalid configuration bound to another workspace reads as not_enabled.
    let other_invalid = crowdstrike_falcon::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &crowdstrike_falcon::probes(&other_invalid, Scope::Workspace("other")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = crowdstrike_falcon::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                "https://api.crowdstrike.com",
            ),
            ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
            (
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                secret_file,
            ),
        ]),
    );

    // Missing, blank, and multiline secret files fail closed as client_secret_unreadable.
    assert_probe(
        &crowdstrike_falcon::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "  \n").unwrap();
    assert_probe(
        &crowdstrike_falcon::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "line1\nline2").unwrap();
    assert_probe(
        &crowdstrike_falcon::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "client_secret_unreadable",
    );

    // Readable secret passes for owning workspace and reads as not_enabled for another workspace.
    std::fs::write(&secret_path, "falcon-fixture-secret\n").unwrap();
    let ready = crowdstrike_falcon::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE")
    );
    assert_probe(
        &crowdstrike_falcon::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn microsoft_defender_endpoint_probe_reports_configured_missing_setting_unreadable_and_workspace_scope()
 {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("defender-secret");
    let cert_path = directory.path().join("defender-cert.pem");
    let secret_file = secret_path.to_str().unwrap();
    let cert_file = cert_path.to_str().unwrap();
    let tenant = "11111111-1111-1111-1111-111111111111";
    let client = "22222222-2222-2222-2222-222222222222";

    let disabled = microsoft_defender_endpoint::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &microsoft_defender_endpoint::probes(&disabled, Scope::Installation).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = microsoft_defender_endpoint::load_with(
        &demo_policy,
        true,
        lookup(&[(
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            "northwind",
        )]),
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = microsoft_defender_endpoint::load_with(
        &policy,
        false,
        lookup(&[(
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            "northwind",
        )]),
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code) in [
        (
            vec![(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                tenant,
            )],
            "workspace_missing",
        ),
        (
            vec![(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                "northwind",
            )],
            "tenant_id_missing",
        ),
        (
            vec![
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                    "northwind",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                    tenant,
                ),
            ],
            "client_id_missing",
        ),
        (
            vec![
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                    "northwind",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                    tenant,
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                    client,
                ),
            ],
            "credential_file_missing",
        ),
        (
            vec![
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                    "northwind",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                    tenant,
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                    client,
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                    secret_file,
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
                    cert_file,
                ),
            ],
            "multiple_credential_files",
        ),
    ] {
        let setup = microsoft_defender_endpoint::load_with(&policy, true, lookup(&settings));
        assert_probe(
            &microsoft_defender_endpoint::probes(&setup, Scope::Installation).await[0],
            ProbeId::MicrosoftDefenderEndpointConnection,
            Status::Failed,
            expected_code,
        );
    }

    let secret_setup = microsoft_defender_endpoint::load_with(
        &policy,
        true,
        lookup(&[
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                "northwind",
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                tenant,
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                client,
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                secret_file,
            ),
        ]),
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "defender-fixture-secret\n").unwrap();
    assert_probe(
        &microsoft_defender_endpoint::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Ok,
        "client_secret_configured",
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&secret_setup, Scope::Workspace("other")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Skipped,
        "not_enabled",
    );

    let cert_setup = microsoft_defender_endpoint::load_with(
        &policy,
        true,
        lookup(&[
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                "northwind",
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                tenant,
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                client,
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
                cert_file,
            ),
        ]),
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "client_certificate_unreadable",
    );
    let (_ec_key, ec_pem) = ec_certificate_pem();
    std::fs::write(&cert_path, ec_pem).unwrap();
    assert_probe(
        &microsoft_defender_endpoint::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "client_certificate_not_rsa",
    );
    std::fs::write(&cert_path, rsa_certificate_pem()).unwrap();
    assert_probe(
        &microsoft_defender_endpoint::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Ok,
        "client_certificate_configured",
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&cert_setup, Scope::Workspace("other")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn crowdstrike_falcon_and_defender_probes_never_leak_secrets_to_output_or_logs() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let falcon_secret = "falcon-sentinel-secret-must-never-appear";
    let defender_secret = "defender-sentinel-secret-must-never-appear";
    let defender_cert_pem = rsa_certificate_pem();

    let falcon_file = directory.path().join("falcon-secret");
    let defender_secret_file = directory.path().join("defender-secret");
    let defender_cert_file = directory.path().join("defender-cert.pem");
    std::fs::write(&falcon_file, falcon_secret).unwrap();
    std::fs::write(&defender_secret_file, defender_secret).unwrap();
    std::fs::write(&defender_cert_file, &defender_cert_pem).unwrap();

    let mut secrets: Vec<&str> = vec![falcon_secret, defender_secret];
    secrets.extend(
        defender_cert_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty()),
    );

    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = async {
        let mut all = Vec::new();
        let falcon_setup = crowdstrike_falcon::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://api.crowdstrike.com",
                ),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    falcon_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(crowdstrike_falcon::probes(&falcon_setup, Scope::Installation).await);

        let defender_secret_setup = microsoft_defender_endpoint::load_with(
            &policy,
            true,
            lookup(&[
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                    "northwind",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                    defender_secret_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(
            microsoft_defender_endpoint::probes(&defender_secret_setup, Scope::Installation).await,
        );

        let defender_cert_setup = microsoft_defender_endpoint::load_with(
            &policy,
            true,
            lookup(&[
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                    "northwind",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
                    defender_cert_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(
            microsoft_defender_endpoint::probes(&defender_cert_setup, Scope::Installation).await,
        );

        serde_json::to_string(&Report::new(all)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;

    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in secrets {
        assert!(!output.contains(secret), "probe output leaked a secret");
        assert!(!logs.contains(secret), "probe logs leaked a secret");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn crowdstrike_falcon_and_defender_workspace_probes_check_existence_and_scope() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let existing = crate::access::random_token().unwrap();
    let missing = crate::access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&existing)
        .execute(&pool)
        .await
        .unwrap();

    let directory = tempfile::tempdir().unwrap();
    let falcon_file = directory.path().join("falcon-secret");
    let defender_file = directory.path().join("defender-secret");
    std::fs::write(&falcon_file, "falcon-workspace-probe-secret\n").unwrap();
    std::fs::write(&defender_file, "defender-workspace-probe-secret\n").unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: Setup::Disabled,
        google: Setup::Disabled,
        google_cloud: Setup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: Setup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: ConnectorSetup::Disabled,
        jamf_pro: ConnectorSetup::Disabled,
        kandji: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: crowdstrike_falcon::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://api.crowdstrike.com",
                ),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    falcon_file.to_str().unwrap(),
                ),
            ]),
        ),
        microsoft_defender_endpoint: microsoft_defender_endpoint::load_with(
            &policy,
            true,
            lookup(&[
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                    workspace,
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                    defender_file.to_str().unwrap(),
                ),
            ]),
        ),
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
        onepassword: ConnectorSetup::Disabled,
        pagerduty: ConnectorSetup::Disabled,
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 2);
    assert_probe(
        &present[0],
        ProbeId::CrowdstrikeFalconWorkspace,
        Status::Ok,
        "workspace_exists",
    );
    assert_probe(
        &present[1],
        ProbeId::MicrosoftDefenderEndpointWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 2);
    assert_probe(
        &absent[0],
        ProbeId::CrowdstrikeFalconWorkspace,
        Status::Failed,
        "workspace_missing",
    );
    assert_probe(
        &absent[1],
        ProbeId::MicrosoftDefenderEndpointWorkspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 2);
    assert_probe(
        &no_db[0],
        ProbeId::CrowdstrikeFalconWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
    assert_probe(
        &no_db[1],
        ProbeId::MicrosoftDefenderEndpointWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
}

#[tokio::test]
async fn kandji_live_probe_classifies_settings_and_token_file_without_leaking() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("kandji-token");
    let token_sentinel = "kandji-live-probe-secret-sentinel-do-not-print";

    let disabled = kandji::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &kandji::probes(&disabled, Scope::Installation).await[0],
        ProbeId::KandjiConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = kandji::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &kandji::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = kandji::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &kandji::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    let missing_url = kandji::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &kandji::probes(&missing_url, Scope::Installation).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "api_url_missing",
    );

    let configured = kandji::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_KANDJI_URL",
                "https://northwind.api.iru.com",
            ),
            (
                "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
                token_path.to_str().unwrap(),
            ),
        ]),
    );
    // Missing token file fails with api_token_unreadable.
    assert_probe(
        &kandji::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "api_token_unreadable",
    );
    // Symlink token file is refused.
    let target_file = dir.path().join("real-token");
    std::fs::write(&target_file, format!("{token_sentinel}\n")).unwrap();
    std::os::unix::fs::symlink(&target_file, &token_path).unwrap();
    assert_probe(
        &kandji::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "api_token_unreadable",
    );
    std::fs::remove_file(&token_path).unwrap();
    // Regular readable file succeeds and never echoes the token.
    std::fs::write(&token_path, format!("{token_sentinel}\n")).unwrap();
    let ready = kandji::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::KandjiConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        !serde_json::to_string(&ready[0])
            .unwrap()
            .contains(token_sentinel)
    );
    // Another workspace sees not_enabled.
    assert_probe(
        &kandji::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::KandjiConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn kandji_workspace_probe_checks_existence_and_scope() {
    let pool = scratch_pool().await;
    let existing = workspace_with(&pool, "operator").await;
    let missing = crate::access::random_token().unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let kandji_file = directory.path().join("kandji-token");
    std::fs::write(&kandji_file, "kandji-workspace-probe-token\n").unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: Setup::Disabled,
        google: Setup::Disabled,
        google_cloud: Setup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: Setup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: ConnectorSetup::Disabled,
        jamf_pro: ConnectorSetup::Disabled,
        kandji: kandji::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_KANDJI_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_KANDJI_URL",
                    "https://northwind.api.kandji.io",
                ),
                (
                    "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
                    kandji_file.to_str().unwrap(),
                ),
            ]),
        ),
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
        onepassword: ConnectorSetup::Disabled,
        pagerduty: ConnectorSetup::Disabled,
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 1);
    assert_probe(
        &present[0],
        ProbeId::KandjiWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 1);
    assert_probe(
        &absent[0],
        ProbeId::KandjiWorkspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 1);
    assert_probe(
        &no_db[0],
        ProbeId::KandjiWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
}

#[tokio::test]
async fn datadog_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api_file = dir.path().join("datadog-api-key");
    let app_file = dir.path().join("datadog-app-key");
    let api_sentinel = "datadog-probe-api-sentinel-111";
    let app_sentinel = "datadog-probe-app-sentinel-222";

    let disabled = datadog::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &datadog::probes(&disabled, Scope::Installation).await[0],
        ProbeId::DatadogConnection,
        Status::Skipped,
        "not_enabled",
    );

    let full = [
        ("OPEN_COMPLIANCE_DATADOG_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_DATADOG_SITE", "datadoghq.eu"),
        (
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
            api_file.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
            app_file.to_str().unwrap(),
        ),
    ];

    let public_demo = datadog::load_with(&demo, true, lookup(&full));
    assert_probe(
        &datadog::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::DatadogConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = datadog::load_with(&policy, false, lookup(&full));
    assert_probe(
        &datadog::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::DatadogConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    let bad_site = datadog::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_DATADOG_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_DATADOG_SITE", "https://evil.example"),
            (
                "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
                api_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
                app_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &datadog::probes(&bad_site, Scope::Installation).await[0],
        ProbeId::DatadogConnection,
        Status::Failed,
        "site_missing",
    );
    // Another workspace sees byte-identical not_enabled even when misconfigured.
    assert_probe(
        &datadog::probes(&bad_site, Scope::Workspace("other")).await[0],
        ProbeId::DatadogConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = datadog::load_with(&policy, true, lookup(&full));
    assert_probe(
        &datadog::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::DatadogConnection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&api_file, format!("{api_sentinel}\n")).unwrap();
    assert_probe(
        &datadog::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::DatadogConnection,
        Status::Failed,
        "app_key_unreadable",
    );
    std::fs::write(&app_file, format!("{app_sentinel}\n")).unwrap();
    let ready = datadog::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::DatadogConnection,
        Status::Ok,
        "configured",
    );
    let serialized = serde_json::to_string(&ready).unwrap();
    assert!(!serialized.contains(api_sentinel));
    assert!(!serialized.contains(app_sentinel));
    assert_probe(
        &datadog::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::DatadogConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn knowbe4_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("knowbe4-api-key");
    let key_file = key_path.to_str().unwrap();

    // Disabled -> skipped not_enabled.
    let disabled = knowbe4::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &knowbe4::probes(&disabled, Scope::Installation).await[0],
        ProbeId::Knowbe4Connection,
        Status::Skipped,
        "not_enabled",
    );

    // Public demo and missing shared OIDC fail with clear codes.
    let public_demo = knowbe4::load_with(
        &demo_policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &knowbe4::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::Knowbe4Connection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = knowbe4::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &knowbe4::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::Knowbe4Connection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code) in [
        (
            vec![(
                "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                "https://us.api.knowbe4.com",
            )],
            "workspace_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_KNOWBE4_BASE_URL", "https://evil.example"),
                ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", key_file),
            ],
            "base_url_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                    "https://us.api.knowbe4.com",
                ),
            ],
            "api_key_file_missing",
        ),
    ] {
        let setup = knowbe4::load_with(&policy, true, lookup(&settings));
        assert_probe(
            &knowbe4::probes(&setup, Scope::Installation).await[0],
            ProbeId::Knowbe4Connection,
            Status::Failed,
            expected_code,
        );
    }

    // Invalid configuration bound to another workspace reads as not_enabled.
    let other_invalid = knowbe4::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &knowbe4::probes(&other_invalid, Scope::Workspace("other")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = knowbe4::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                "https://eu.api.knowbe4.com",
            ),
            ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", key_file),
        ]),
    );

    // Missing, blank, and multiline API key files fail closed as api_key_unreadable.
    assert_probe(
        &knowbe4::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_path, "  \n").unwrap();
    assert_probe(
        &knowbe4::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_path, "line1\nline2").unwrap();
    assert_probe(
        &knowbe4::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Failed,
        "api_key_unreadable",
    );

    // Readable API key passes for owning workspace and reads as not_enabled for another workspace.
    let sentinel = "kb4-probe-sentinel-secret-must-not-leak";
    std::fs::write(&key_path, format!("{sentinel}\n")).unwrap();
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let ready = knowbe4::probes(&configured, Scope::Workspace("northwind"))
        .with_subscriber(subscriber)
        .await;
    assert_probe(
        &ready[0],
        ProbeId::Knowbe4Connection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE")
    );
    let serialized = serde_json::to_string(&Report::new(ready)).unwrap();
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(!serialized.contains(sentinel));
    assert!(!logs.contains(sentinel));

    assert_probe(
        &knowbe4::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn knowbe4_workspace_probe_checks_existence_and_scope() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let existing = crate::access::random_token().unwrap();
    let missing = crate::access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&existing)
        .execute(&pool)
        .await
        .unwrap();

    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("knowbe4-key");
    std::fs::write(&key_file, "knowbe4-workspace-probe-secret\n").unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: Setup::Disabled,
        google: Setup::Disabled,
        google_cloud: Setup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: Setup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: ConnectorSetup::Disabled,
        jamf_pro: ConnectorSetup::Disabled,
        kandji: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: knowbe4::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                    "https://us.api.knowbe4.com",
                ),
                (
                    "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
                    key_file.to_str().unwrap(),
                ),
            ]),
        ),
        onepassword: ConnectorSetup::Disabled,
        pagerduty: ConnectorSetup::Disabled,
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 1);
    assert_probe(
        &present[0],
        ProbeId::Knowbe4Workspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 1);
    assert_probe(
        &absent[0],
        ProbeId::Knowbe4Workspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 1);
    assert_probe(
        &no_db[0],
        ProbeId::Knowbe4Workspace,
        Status::Skipped,
        "database_unavailable",
    );
}

#[tokio::test]
async fn onepassword_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("onepassword-secret");
    let secret_file = secret_path.to_str().unwrap();

    let disabled = onepassword::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &onepassword::probes(&disabled, Scope::Installation).await[0],
        ProbeId::OnepasswordConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo = onepassword::load_with(
        &demo_policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &onepassword::probes(&demo, Scope::Installation).await[0],
        ProbeId::OnepasswordConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = onepassword::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &onepassword::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::OnepasswordConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code) in [
        (
            vec![(
                "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                "https://api.1password.com",
            )],
            "workspace_missing",
        ),
        (
            vec![("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind")],
            "base_url_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                    "https://api.1password.com",
                ),
            ],
            "account_id_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                    "https://api.1password.com",
                ),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                    "WX52YXL2MVEPBK43P3R4XMWKXI",
                ),
            ],
            "client_id_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                    "https://api.1password.com",
                ),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                    "WX52YXL2MVEPBK43P3R4XMWKXI",
                ),
                ("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID", "op-client-id"),
            ],
            "client_secret_file_missing",
        ),
    ] {
        let setup = onepassword::load_with(&policy, true, lookup(&settings));
        assert_probe(
            &onepassword::probes(&setup, Scope::Installation).await[0],
            ProbeId::OnepasswordConnection,
            Status::Failed,
            expected_code,
        );
    }

    let other_invalid = onepassword::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &onepassword::probes(&other_invalid, Scope::Workspace("other")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = onepassword::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                "https://api.1password.com",
            ),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                "WX52YXL2MVEPBK43P3R4XMWKXI",
            ),
            ("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID", "op-client-id"),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
                secret_file,
            ),
        ]),
    );

    assert_probe(
        &onepassword::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "  \n").unwrap();
    assert_probe(
        &onepassword::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "line1\nline2").unwrap();
    assert_probe(
        &onepassword::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Failed,
        "client_secret_unreadable",
    );

    let secret_sentinel = "onepassword-live-probe-secret-sentinel";
    std::fs::write(&secret_path, format!("{secret_sentinel}\n")).unwrap();
    let ready = onepassword::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::OnepasswordConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE")
    );
    assert!(
        !serde_json::to_string(&ready)
            .unwrap()
            .contains(secret_sentinel)
    );
    assert_probe(
        &onepassword::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn pagerduty_probe_reports_modes_invalid_settings_workspace_scope_and_no_secret_leaks() {
    let policy = AccessPolicy::new("https://compliance.northwind.example", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();

    let disabled = pagerduty::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &pagerduty::probes(&disabled, Scope::Installation).await[0],
        ProbeId::PagerdutyConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo = pagerduty::load_with(
        &demo_policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &pagerduty::probes(&demo, Scope::Installation).await[0],
        ProbeId::PagerdutyConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = pagerduty::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &pagerduty::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::PagerdutyConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    let both_modes = pagerduty::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN", "northwind"),
            ("OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE", "/run/secrets/key"),
            ("OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID", "pd-client"),
            (
                "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
                "/run/secrets/secret",
            ),
        ]),
    );
    assert_probe(
        &pagerduty::probes(&both_modes, Scope::Installation).await[0],
        ProbeId::PagerdutyConnection,
        Status::Failed,
        "multiple_auth_modes",
    );

    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("pagerduty-api-key");
    let secret_value = "sentinel-pagerduty-api-key-never-print";
    let key_setup = pagerduty::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &pagerduty::probes(&key_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::PagerdutyConnection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_file, format!("{secret_value}\n")).unwrap();
    let ready = pagerduty::probes(&key_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::PagerdutyConnection,
        Status::Ok,
        "api_key_configured",
    );
    let rendered = serde_json::to_string(&ready).unwrap();
    assert!(!rendered.contains(secret_value));
    assert!(!rendered.contains(key_file.to_str().unwrap()));

    // Another workspace sees PagerDuty as not_enabled.
    assert_probe(
        &pagerduty::probes(&key_setup, Scope::Workspace("other")).await[0],
        ProbeId::PagerdutyConnection,
        Status::Skipped,
        "not_enabled",
    );

    // OAuth mode readable check.
    let oauth_file = dir.path().join("pagerduty-oauth-secret");
    std::fs::write(&oauth_file, "sentinel-oauth-secret-never-print\n").unwrap();
    let oauth_setup = pagerduty::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_PAGERDUTY_REGION", "eu"),
            ("OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN", "northwind-eu"),
            ("OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID", "pd-client-eu"),
            (
                "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
                oauth_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &pagerduty::probes(&oauth_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::PagerdutyConnection,
        Status::Ok,
        "oauth_configured",
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pagerduty_workspace_probe_reports_existence_cross_workspace_and_no_db() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let existing = crate::access::random_token().unwrap();
    let missing = crate::access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&existing)
        .execute(&pool)
        .await
        .unwrap();

    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("pagerduty-api-key");
    std::fs::write(&key_file, "pagerduty-workspace-probe-secret\n").unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: Setup::Disabled,
        google: Setup::Disabled,
        google_cloud: Setup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: Setup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: ConnectorSetup::Disabled,
        jamf_pro: ConnectorSetup::Disabled,
        kandji: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
        onepassword: ConnectorSetup::Disabled,
        pagerduty: pagerduty::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
                    key_file.to_str().unwrap(),
                ),
            ]),
        ),
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 1);
    assert_probe(
        &present[0],
        ProbeId::PagerdutyWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let own_scope = database::connector_workspaces(
        Some(&pool),
        &target(&existing),
        Scope::Workspace(&existing),
    )
    .await;
    assert_eq!(own_scope.len(), 1);
    assert_probe(
        &own_scope[0],
        ProbeId::PagerdutyWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 1);
    assert_probe(
        &absent[0],
        ProbeId::PagerdutyWorkspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 1);
    assert_probe(
        &no_db[0],
        ProbeId::PagerdutyWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
}

#[tokio::test]
async fn bamboohr_probe_reports_dual_credentials_both_modes_unreadable_and_workspace_scope() {
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("bamboohr-key");
    let token_file = dir.path().join("bamboohr-token");
    let key_secret = "bamboohr-live-probe-key-sentinel-9a8b7c";
    let token_secret = "bamboohr-live-probe-token-sentinel-1d2e3f";

    let disabled = bamboohr::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &bamboohr::probes(&disabled, Scope::Installation).await[0],
        ProbeId::BamboohrConnection,
        Status::Skipped,
        "not_enabled",
    );
    assert_probe(
        &bamboohr::probes(
            &bamboohr::load_with(
                &demo,
                true,
                lookup(&[("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind")]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "public_demo",
    );
    assert_probe(
        &bamboohr::probes(
            &bamboohr::load_with(
                &policy,
                false,
                lookup(&[("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind")]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "shared_sign_in_required",
    );
    assert_probe(
        &bamboohr::probes(
            &bamboohr::load_with(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "bad.host"),
                    (
                        "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                        key_file.to_str().unwrap(),
                    ),
                ]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "subdomain_invalid",
    );
    // Dedicated Issue when both credential files are set.
    let dual = bamboohr::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
                token_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &bamboohr::probes(&dual, Scope::Workspace("northwind")).await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "multiple_credential_files",
    );
    assert_probe(
        &bamboohr::probes(&dual, Scope::Workspace("other")).await[0],
        ProbeId::BamboohrConnection,
        Status::Skipped,
        "not_enabled",
    );

    // API key mode: missing -> invalid (colon) -> valid -> workspace isolation.
    let key_setup = bamboohr::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &bamboohr::probes(&key_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_file, "bad:key\n").unwrap();
    assert_probe(
        &bamboohr::probes(&key_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_file, format!("{key_secret}\n")).unwrap();
    let ok_key = bamboohr::probes(&key_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ok_key[0],
        ProbeId::BamboohrConnection,
        Status::Ok,
        "api_key_configured",
    );
    assert!(!serde_json::to_string(&ok_key).unwrap().contains(key_secret));
    assert_probe(
        &bamboohr::probes(&key_setup, Scope::Workspace("other")).await[0],
        ProbeId::BamboohrConnection,
        Status::Skipped,
        "not_enabled",
    );

    // OAuth access token mode: missing -> valid.
    let token_setup = bamboohr::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
                token_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &bamboohr::probes(&token_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "access_token_unreadable",
    );
    std::fs::write(&token_file, format!("{token_secret}\n")).unwrap();
    let ok_token = bamboohr::probes(&token_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ok_token[0],
        ProbeId::BamboohrConnection,
        Status::Ok,
        "access_token_configured",
    );
    assert!(
        !serde_json::to_string(&ok_token)
            .unwrap()
            .contains(token_secret)
    );
}

#[tokio::test]
async fn deel_probe_reports_missing_unreadable_valid_and_workspace_scope() {
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("deel-token");
    let token_secret = "deel-live-probe-token-sentinel-4f5e6d";

    let disabled = deel::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &deel::probes(&disabled, Scope::Installation).await[0],
        ProbeId::DeelConnection,
        Status::Skipped,
        "not_enabled",
    );
    assert_probe(
        &deel::probes(
            &deel::load_with(
                &demo,
                true,
                lookup(&[("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind")]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::DeelConnection,
        Status::Failed,
        "public_demo",
    );
    assert_probe(
        &deel::probes(
            &deel::load_with(
                &policy,
                false,
                lookup(&[("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind")]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::DeelConnection,
        Status::Failed,
        "shared_sign_in_required",
    );
    assert_probe(
        &deel::probes(
            &deel::load_with(
                &policy,
                true,
                lookup(&[("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind")]),
            ),
            Scope::Workspace("northwind"),
        )
        .await[0],
        ProbeId::DeelConnection,
        Status::Failed,
        "token_file_missing",
    );

    let setup = deel::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_DEEL_TOKEN_FILE",
                token_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &deel::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::DeelConnection,
        Status::Failed,
        "token_unreadable",
    );
    std::fs::write(&token_file, format!("{token_secret}\n")).unwrap();
    let ok = deel::probes(&setup, Scope::Workspace("northwind")).await;
    assert_probe(&ok[0], ProbeId::DeelConnection, Status::Ok, "configured");
    assert!(!serde_json::to_string(&ok).unwrap().contains(token_secret));
    assert_probe(
        &deel::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::DeelConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn hr_probes_fail_when_multiple_hr_connectors_target_same_workspace_and_respect_scope() {
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let rip_file = dir.path().join("rippling-token");
    let bhr_file = dir.path().join("bamboohr-key");
    let deel_file = dir.path().join("deel-token");
    std::fs::write(&rip_file, "rippling-token-value\n").unwrap();
    std::fs::write(&bhr_file, "bamboohr-key-value\n").unwrap();
    std::fs::write(&deel_file, "deel-token-value\n").unwrap();

    let load_rip = |ws: &str| {
        rippling::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", ws),
                (
                    "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                    rip_file.to_str().unwrap(),
                ),
            ]),
        )
    };
    let load_bhr = |ws: &str| {
        bamboohr::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", ws),
                ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                (
                    "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                    bhr_file.to_str().unwrap(),
                ),
            ]),
        )
    };
    let load_deel = |ws: &str| {
        deel::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_DEEL_WORKSPACE", ws),
                (
                    "OPEN_COMPLIANCE_DEEL_TOKEN_FILE",
                    deel_file.to_str().unwrap(),
                ),
            ]),
        )
    };

    // 1. All 4 same-workspace conflict combinations fail with code "multiple_hr_sources" and name
    //    the exact conflicting connectors and setting prefixes.
    let rip_nw = load_rip("northwind");
    let bhr_nw = load_bhr("northwind");
    let deel_nw = load_deel("northwind");
    let off_rip = ConnectorSetup::Disabled;
    let off_bhr = ConnectorSetup::Disabled;
    let off_deel = ConnectorSetup::Disabled;

    for (name, r, b, d, expected_names) in [
        (
            "rippling+bamboohr",
            &rip_nw,
            &bhr_nw,
            &off_deel,
            &["OPEN_COMPLIANCE_RIPPLING_*", "OPEN_COMPLIANCE_BAMBOOHR_*"][..],
        ),
        (
            "rippling+deel",
            &rip_nw,
            &off_bhr,
            &deel_nw,
            &["OPEN_COMPLIANCE_RIPPLING_*", "OPEN_COMPLIANCE_DEEL_*"],
        ),
        (
            "bamboohr+deel",
            &off_rip,
            &bhr_nw,
            &deel_nw,
            &["OPEN_COMPLIANCE_BAMBOOHR_*", "OPEN_COMPLIANCE_DEEL_*"],
        ),
        (
            "all-three",
            &rip_nw,
            &bhr_nw,
            &deel_nw,
            &[
                "OPEN_COMPLIANCE_RIPPLING_*",
                "OPEN_COMPLIANCE_BAMBOOHR_*",
                "OPEN_COMPLIANCE_DEEL_*",
            ],
        ),
    ] {
        let mut rp = rippling::probes(r, Scope::Workspace("northwind")).await;
        let mut bp = bamboohr::probes(b, Scope::Workspace("northwind")).await;
        let mut dp = deel::probes(d, Scope::Workspace("northwind")).await;
        apply_hr_workspace_conflicts(
            r,
            b,
            d,
            Scope::Workspace("northwind"),
            &mut rp,
            &mut bp,
            &mut dp,
        );
        for (setup_ready, probe, id) in [
            (
                matches!(r, ConnectorSetup::Ready(_)),
                &rp[0],
                ProbeId::RipplingConnection,
            ),
            (
                matches!(b, ConnectorSetup::Ready(_)),
                &bp[0],
                ProbeId::BamboohrConnection,
            ),
            (
                matches!(d, ConnectorSetup::Ready(_)),
                &dp[0],
                ProbeId::DeelConnection,
            ),
        ] {
            if setup_ready {
                assert_probe(probe, id, Status::Failed, "multiple_hr_sources");
                let hint = probe.hint.expect("conflict hint");
                for expected in expected_names {
                    assert!(
                        hint.contains(expected),
                        "{name}: hint missing {expected}: {hint}"
                    );
                }
            } else {
                assert_probe(probe, id, Status::Skipped, "not_enabled");
            }
        }
    }

    // 2. Scope isolation: another workspace ("other") never sees "northwind"'s HR conflict.
    let mut rp_other = rippling::probes(&rip_nw, Scope::Workspace("other")).await;
    let mut bp_other = bamboohr::probes(&bhr_nw, Scope::Workspace("other")).await;
    let mut dp_other = deel::probes(&off_deel, Scope::Workspace("other")).await;
    apply_hr_workspace_conflicts(
        &rip_nw,
        &bhr_nw,
        &off_deel,
        Scope::Workspace("other"),
        &mut rp_other,
        &mut bp_other,
        &mut dp_other,
    );
    assert_probe(
        &rp_other[0],
        ProbeId::RipplingConnection,
        Status::Skipped,
        "not_enabled",
    );
    assert_probe(
        &bp_other[0],
        ProbeId::BamboohrConnection,
        Status::Skipped,
        "not_enabled",
    );
    assert_probe(
        &dp_other[0],
        ProbeId::DeelConnection,
        Status::Skipped,
        "not_enabled",
    );

    // 3. Different workspaces in the same deployment remain Ok.
    let rip_a = load_rip("ws-a");
    let bhr_b = load_bhr("ws-b");
    let deel_c = load_deel("ws-c");
    let mut rp_all = rippling::probes(&rip_a, Scope::Installation).await;
    let mut bp_all = bamboohr::probes(&bhr_b, Scope::Installation).await;
    let mut dp_all = deel::probes(&deel_c, Scope::Installation).await;
    apply_hr_workspace_conflicts(
        &rip_a,
        &bhr_b,
        &deel_c,
        Scope::Installation,
        &mut rp_all,
        &mut bp_all,
        &mut dp_all,
    );
    assert_probe(
        &rp_all[0],
        ProbeId::RipplingConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &bp_all[0],
        ProbeId::BamboohrConnection,
        Status::Ok,
        "api_key_configured",
    );
    assert_probe(
        &dp_all[0],
        ProbeId::DeelConnection,
        Status::Ok,
        "configured",
    );
}

#[tokio::test]
async fn jira_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut approval = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    approval.approval_example = true;

    let disabled = jira::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &jira::probes(&disabled, Scope::Installation).await[0],
        ProbeId::JiraConnection,
        Status::Skipped,
        "not_enabled",
    );

    let cloud_id = crate::jira::test_support::CLOUD_ID;
    let demo_setup = jira::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jira::probes(&demo_setup, Scope::Installation).await[0],
        ProbeId::JiraConnection,
        Status::Failed,
        "public_demo",
    );

    let approval_setup = jira::load_with(
        &approval,
        true,
        lookup(&[("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jira::probes(&approval_setup, Scope::Installation).await[0],
        ProbeId::JiraConnection,
        Status::Failed,
        "approval_example",
    );

    let no_oidc = jira::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jira::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::JiraConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("jira-token");
    let entries = [
        ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", cloud_id),
        (
            "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
            token_path.to_str().unwrap(),
        ),
    ];
    let setup = jira::load_with(&policy, true, lookup(&entries));
    assert_probe(
        &jira::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::JiraConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "valid-jira-token-123\n").unwrap();
    assert_probe(
        &jira::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::JiraConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &jira::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::JiraConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn linear_probe_reports_configured_personal_api_key_unreadable_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut approval = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    approval.approval_example = true;

    let disabled = linear::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &linear::probes(&disabled, Scope::Installation).await[0],
        ProbeId::LinearConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo_setup = linear::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &linear::probes(&demo_setup, Scope::Installation).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "public_demo",
    );

    let approval_setup = linear::load_with(
        &approval,
        true,
        lookup(&[("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &linear::probes(&approval_setup, Scope::Installation).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "approval_example",
    );

    let no_oidc = linear::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &linear::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("linear-token");
    let entries = [
        ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
        (
            "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
            token_path.to_str().unwrap(),
        ),
    ];
    let setup = linear::load_with(&policy, true, lookup(&entries));
    assert_probe(
        &linear::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "lin_api_rejected_rw_key\n").unwrap();
    assert_probe(
        &linear::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "personal_api_key_rejected",
    );

    std::fs::write(&token_path, "valid-linear-oauth-token-123\n").unwrap();
    assert_probe(
        &linear::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &linear::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::LinearConnection,
        Status::Skipped,
        "not_enabled",
    );

    // OAuth client_credentials mode: mutual exclusivity, missing halves, unreadable secret,
    // configured probe without leaking secrets, and workspace scope isolation.
    let secret_path = dir.path().join("linear-oauth-client-secret");
    let both_modes = linear::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            (
                "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                token_path.to_str().unwrap(),
            ),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "linear-client-1"),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                secret_path.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &linear::probes(&both_modes, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "multiple_auth_modes",
    );

    let creds_missing = linear::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
        ]),
    );
    assert_probe(
        &linear::probes(&creds_missing, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "credentials_missing",
    );

    let missing_client_id = linear::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                secret_path.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &linear::probes(&missing_client_id, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "client_id_missing",
    );

    let missing_secret_file = linear::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "linear-client-1"),
        ]),
    );
    assert_probe(
        &linear::probes(&missing_secret_file, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "client_secret_file_missing",
    );

    let oauth_setup = linear::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "linear-client-1"),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                secret_path.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &linear::probes(&oauth_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "client_secret_unreadable",
    );

    let oauth_secret = "linear-live-probe-oauth-secret-sentinel";
    std::fs::write(&secret_path, format!("{oauth_secret}\n")).unwrap();
    let oauth_probe = &linear::probes(&oauth_setup, Scope::Workspace("northwind")).await[0];
    assert_probe(
        oauth_probe,
        ProbeId::LinearConnection,
        Status::Ok,
        "oauth_configured",
    );
    assert!(
        !serde_json::to_string(oauth_probe)
            .unwrap()
            .contains(oauth_secret)
    );
    assert_probe(
        &linear::probes(&oauth_setup, Scope::Workspace("other")).await[0],
        ProbeId::LinearConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn snyk_probe_reports_configured_unreadable_refusals_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut approval = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    approval.approval_example = true;

    let disabled = snyk::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &snyk::probes(&disabled, Scope::Installation).await[0],
        ProbeId::SnykConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo_setup = snyk::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &snyk::probes(&demo_setup, Scope::Installation).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "public_demo",
    );

    for shared_oidc in [true, false] {
        let approval_setup = snyk::load_with(
            &approval,
            shared_oidc,
            lookup(&[("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind")]),
        );
        assert_probe(
            &snyk::probes(&approval_setup, Scope::Installation).await[0],
            ProbeId::SnykConnection,
            Status::Failed,
            "approval_example",
        );
    }

    let no_oidc = snyk::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &snyk::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("snyk-token");
    let bad_region = snyk::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_SNYK_REGION", "SNYK-XX-99"),
            (
                "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                token_path.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &snyk::probes(&bad_region, Scope::Workspace("northwind")).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "region_invalid",
    );
    assert_probe(
        &snyk::probes(&bad_region, Scope::Workspace("other")).await[0],
        ProbeId::SnykConnection,
        Status::Skipped,
        "not_enabled",
    );

    let bad_org = snyk::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_SNYK_REGION", "SNYK-US-01"),
            (
                "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                token_path.to_str().unwrap(),
            ),
            ("OPEN_COMPLIANCE_SNYK_ORG_ID", "not-a-uuid"),
        ]),
    );
    assert_probe(
        &snyk::probes(&bad_org, Scope::Workspace("northwind")).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "org_id_invalid",
    );

    let entries = [
        ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_SNYK_REGION", "snyk-eu-01"),
        (
            "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
            token_path.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_SNYK_ORG_ID",
            crate::snyk::test_support::ORG_NORTHWIND_ID,
        ),
    ];
    let setup = snyk::load_with(&policy, true, lookup(&entries));
    assert_probe(
        &snyk::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "api_token_unreadable",
    );

    std::fs::write(&token_path, "valid-snyk-service-account-token\n").unwrap();
    let ok_probe = snyk::probes(&setup, Scope::Workspace("northwind"))
        .await
        .remove(0);
    assert_probe(&ok_probe, ProbeId::SnykConnection, Status::Ok, "configured");
    assert!(
        !serde_json::to_string(&ok_probe)
            .unwrap()
            .contains("valid-snyk-service-account-token")
    );
    assert_probe(
        &snyk::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::SnykConnection,
        Status::Skipped,
        "not_enabled",
    );
}
