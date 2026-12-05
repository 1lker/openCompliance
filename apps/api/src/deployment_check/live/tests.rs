use std::{
    io,
    num::NonZeroU64,
    os::unix::fs::PermissionsExt,
    process::Command,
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
    let output = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    output.stdout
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
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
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
