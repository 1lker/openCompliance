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

mod compose_connectors;
mod core;
mod endpoints_and_mdm;
mod identity_and_hr;
mod platforms_and_saas;

const CLIENT_SECRET: &str = "synthetic-oidc-client-secret-for-test-only";

const INSTALLATION_TOKEN: &str = "ghs_synthetic_installation_token_for_test_only";

const REQUIRED_ACR: &str = "fixture-high-assurance";

fn connector_setup_docs() -> String {
    let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    let mut guide = std::fs::read_to_string(docs.join("connector-setup.md")).unwrap();
    for entry in std::fs::read_dir(docs.join("connectors")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "md") {
            guide.push_str(&std::fs::read_to_string(path).unwrap());
        }
    }
    guide
}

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
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let key_pem = key.serialize_pem();
    let cert_pem = CertificateParams::new(Vec::new())
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem();
    (key_pem.clone(), format!("{key_pem}{cert_pem}"))
}
