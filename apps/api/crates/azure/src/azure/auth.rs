//! Short-lived Azure Resource Manager tokens. An app registration authenticates with the
//! OAuth 2.0 client credentials grant at its tenant's token endpoint, with a client secret
//! or a client assertion signed by its certificate; when `OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI=true`
//! is set without an app registration, the token comes from the Azure CLI login on the server
//! host. Tokens and secrets stay in memory and are never stored or logged.

use std::{
    io::Read,
    os::unix::process::CommandExt,
    process::{Command, Stdio},
};

use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use open_compliance_connectors::microsoft_graph::auth as shared;
use open_compliance_google_workspace::REQUEST_TIMEOUT;
use rustix::process::{Pid, Signal, kill_process_group};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Credentials;

/// The one scope every ARM token asks for: Azure Resource Manager with the roles granted to the
/// identity.
pub(crate) const ARM_SCOPE: &str = "https://management.azure.com/.default";
/// Microsoft Graph scope for user directory lookups when the identity holds `User.Read.All`.
pub(crate) const GRAPH_SCOPE: &str = shared::GRAPH_SCOPE;
/// The Azure CLI executable on the server host.
const AZURE_CLI: &str = "az";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureCredentialSource)]
pub enum CredentialSource {
    ClientSecret,
    ClientCertificate,
    AzureCli,
}

impl Credentials {
    pub fn source(&self) -> CredentialSource {
        match self {
            Self::ClientSecret { .. } => CredentialSource::ClientSecret,
            Self::ClientCertificate { .. } => CredentialSource::ClientCertificate,
            Self::AzureCli => CredentialSource::AzureCli,
        }
    }

    pub(crate) fn client_id(&self) -> Option<&str> {
        match self {
            Self::ClientSecret { client_id, .. } | Self::ClientCertificate { client_id, .. } => {
                Some(client_id)
            }
            Self::AzureCli => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// The secret, certificate or Azure CLI could not be read on the server.
    Unreadable,
    /// Microsoft Entra ID or the Azure CLI refused the credential.
    Refused,
    /// The token endpoint could not be reached or answered unexpectedly.
    Unavailable,
    /// The token endpoint returned a `2xx` response larger than the deployment limit allows.
    ResponseTooLarge,
}

impl From<shared::AuthError> for AuthError {
    fn from(error: shared::AuthError) -> Self {
        match error {
            shared::AuthError::Unreadable | shared::AuthError::NotRsaKey => Self::Unreadable,
            shared::AuthError::Refused => Self::Refused,
            shared::AuthError::Unavailable => Self::Unavailable,
            shared::AuthError::ResponseTooLarge => Self::ResponseTooLarge,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliToken {
    access_token: String,
}

pub fn token_endpoint(tenant: &str) -> String {
    shared::token_endpoint(tenant)
}

/// The base64url SHA-256 thumbprint of the certificate's DER encoding (`x5t#S256`).
pub fn thumbprint(pem: &str) -> Option<String> {
    shared::thumbprint(pem)
}

/// A client assertion for the token endpoint, signed with the certificate's private key.
pub fn client_assertion(pem: &str, client_id: &str, audience: &str) -> Option<String> {
    shared::client_assertion(pem, client_id, audience).ok()
}

/// Classifies an Entra ID OAuth 2.0 token endpoint failure: throttling (`429`) and server errors
/// are transient unavailability, whereas client/credential refusals (`400`/`401`/`403` with OAuth
/// error codes) indicate a refused credential.
#[cfg(test)]
pub(crate) fn classify_token_error(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
) -> AuthError {
    let body = (!body.is_null()).then_some(body);
    shared::token_error_status(status, body)
        .err()
        .map(AuthError::from)
        .unwrap_or(AuthError::Unavailable)
}

#[cfg(any(test, feature = "test-support"))]
tokio::task_local! {
    static TEST_TOKEN_ENDPOINT: String;
    static TEST_AZURE_CLI: String;
}

/// Runs `future` with a local Azure CLI program override for tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn scope_azure_cli<F: std::future::Future>(program: String, future: F) -> F::Output {
    TEST_AZURE_CLI.scope(program, future).await
}

/// Runs `future` with a local Entra token endpoint override for tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn scope_token_endpoint<F: std::future::Future>(
    endpoint: String,
    future: F,
) -> F::Output {
    TEST_TOKEN_ENDPOINT.scope(endpoint, future).await
}

fn effective_azure_cli() -> String {
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(program) = TEST_AZURE_CLI.try_with(Clone::clone) {
        return program;
    }
    AZURE_CLI.to_owned()
}

/// The Azure CLI's token for the tenant and scope, from the signed-in CLI on this host. The CLI
/// gets no input and as long as one connector request to answer; one that hangs is stopped with
/// every process it started, since it runs in a process group of its own.
pub async fn cli_token_for_scope(
    program: &str,
    tenant: &str,
    scope: &str,
) -> Result<String, AuthError> {
    let mut child = Command::new(program)
        .args([
            "account",
            "get-access-token",
            "--scope",
            scope,
            "--tenant",
            tenant,
            "--output",
            "json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| AuthError::Unreadable)?;
    let group = Pid::from_child(&child);
    let stdout = child.stdout.take();
    let finished = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        stdout?.read_to_end(&mut bytes).ok()?;
        let status = child.wait().ok()?;
        Some((status, bytes))
    });
    let Ok(Ok(Some((status, bytes)))) = tokio::time::timeout(REQUEST_TIMEOUT, finished).await
    else {
        // The CLI and every process it started are stopped, which closes their output; the
        // reader then reaps the CLI.
        let _ = kill_process_group(group, Signal::KILL);
        return Err(AuthError::Unavailable);
    };
    if !status.success() {
        return Err(AuthError::Refused);
    }
    serde_json::from_slice::<CliToken>(&bytes)
        .map(|token| token.access_token)
        .map_err(|_| AuthError::Unavailable)
}

/// The Azure CLI's token for the tenant, from the signed-in CLI on this host.
pub async fn cli_token(program: &str, tenant: &str) -> Result<String, AuthError> {
    cli_token_for_scope(program, tenant, ARM_SCOPE).await
}

/// A fresh bearer token for the configured identity and OAuth 2.0 scope.
pub async fn token_for_scope(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
    scope: &str,
) -> Result<String, AuthError> {
    let app_credentials = match credentials {
        Credentials::ClientSecret { client_id, file } => shared::Credentials::ClientSecret {
            client_id: client_id.clone(),
            file: file.clone(),
        },
        Credentials::ClientCertificate { client_id, file } => {
            shared::Credentials::ClientCertificate {
                client_id: client_id.clone(),
                file: file.clone(),
            }
        }
        Credentials::AzureCli => {
            let program = effective_azure_cli();
            return cli_token_for_scope(&program, tenant, scope).await;
        }
    };
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(endpoint) = TEST_TOKEN_ENDPOINT.try_with(Clone::clone) {
        return shared::token_for_scope_at(client, &endpoint, tenant, &app_credentials, scope)
            .await
            .map_err(AuthError::from);
    }
    shared::token_for_scope(client, tenant, &app_credentials, scope)
        .await
        .map_err(AuthError::from)
}

/// Extracts a safe human-readable identity claim (UPN/email for users, app/object ID for
/// service principals) from a JWT access token payload without logging or returning the token.
fn jwt_identity(token: &str) -> Option<String> {
    let mut parts = token.split('.');
    let (Some(_header), Some(payload), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| URL_SAFE.decode(payload))
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    for key in [
        "upn",
        "preferred_username",
        "unique_name",
        "email",
        "azp",
        "appid",
        "oid",
        "sub",
    ] {
        if let Some(value) = claims.get(key).and_then(serde_json::Value::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Names the identity a verified Azure token belongs to: the JWT identity claim when present,
/// falling back to the configured application client ID for app registrations.
pub fn token_identity(token: &str, credentials: &Credentials) -> Option<String> {
    jwt_identity(token).or_else(|| credentials.client_id().map(str::to_owned))
}

/// A fresh Azure Resource Manager token for the configured identity.
pub async fn token(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
) -> Result<String, AuthError> {
    token_for_scope(client, tenant, credentials, ARM_SCOPE).await
}

/// A fresh Microsoft Graph token for the configured identity.
pub async fn graph_token(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
) -> Result<String, AuthError> {
    token_for_scope(client, tenant, credentials, GRAPH_SCOPE).await
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        time::Duration,
    };

    use super::*;

    const TEST_TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
    const TEST_CLIENT_ID: &str = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "{prefix}-{}",
                crate::access::random_token().unwrap()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn spawn_token_server(
        status_line: &'static str,
        response_body: &str,
    ) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body_owned = response_body.to_owned();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream);
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
            let mut request_body = vec![0u8; content_length];
            if content_length > 0 {
                reader.read_exact(&mut request_body).unwrap();
            }
            let mut stream = reader.into_inner();
            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_owned}",
                body_owned.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            String::from_utf8_lossy(&request_body).into_owned()
        });
        (format!("http://{addr}/oauth2/v2.0/token"), handle)
    }

    fn write_fake_cli(dir: &TempDir, name: &str, script: &str) -> PathBuf {
        let path = dir.0.join(name);
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn parse_form(body: &str) -> HashMap<String, String> {
        url::form_urlencoded::parse(body.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    #[tokio::test]
    async fn cli_token_for_scope_passes_graph_scope_and_maps_cli_errors() {
        let dir = TempDir::new("open-compliance-azure-cli-scope");
        let args_file = dir.0.join("args.txt");
        let ok_cli = write_fake_cli(
            &dir,
            "az-ok",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '{{\"accessToken\":\"cli-graph-tok\"}}'\n",
                args_file.display()
            ),
        );

        let token_val = cli_token_for_scope(ok_cli.to_str().unwrap(), TEST_TENANT, GRAPH_SCOPE)
            .await
            .unwrap();
        assert_eq!(token_val, "cli-graph-tok");
        let args: Vec<String> = std::fs::read_to_string(&args_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            args,
            vec![
                "account",
                "get-access-token",
                "--scope",
                GRAPH_SCOPE,
                "--tenant",
                TEST_TENANT,
                "--output",
                "json"
            ]
        );

        // `cli_token` continues requesting ARM_SCOPE.
        let arm_val = cli_token(ok_cli.to_str().unwrap(), TEST_TENANT)
            .await
            .unwrap();
        assert_eq!(arm_val, "cli-graph-tok");
        let arm_args: Vec<String> = std::fs::read_to_string(&args_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(arm_args[3], ARM_SCOPE);

        let refused_cli = write_fake_cli(&dir, "az-refused", "#!/bin/sh\nexit 1\n");
        assert_eq!(
            cli_token_for_scope(refused_cli.to_str().unwrap(), TEST_TENANT, GRAPH_SCOPE).await,
            Err(AuthError::Refused)
        );

        let bad_json_cli = write_fake_cli(&dir, "az-bad", "#!/bin/sh\nprintf 'not-json'\n");
        assert_eq!(
            cli_token_for_scope(bad_json_cli.to_str().unwrap(), TEST_TENANT, GRAPH_SCOPE).await,
            Err(AuthError::Unavailable)
        );

        assert_eq!(
            cli_token_for_scope(
                dir.0.join("missing").to_str().unwrap(),
                TEST_TENANT,
                GRAPH_SCOPE
            )
            .await,
            Err(AuthError::Unreadable)
        );
    }

    #[tokio::test]
    async fn graph_token_requests_graph_scope_for_secret_certificate_and_cli_and_maps_errors() {
        let dir = TempDir::new("open-compliance-azure-graph-token");
        let client = crate::azure::schedule::client().unwrap();

        // 1. ClientSecret sends GRAPH_SCOPE for `graph_token` and ARM_SCOPE for `token`.
        let secret_file = dir.0.join("secret");
        std::fs::write(&secret_file, "fixture-client-secret\n").unwrap();
        let secret_creds = Credentials::ClientSecret {
            client_id: TEST_CLIENT_ID.to_owned(),
            file: secret_file,
        };

        let (endpoint, server) =
            spawn_token_server("200 OK", r#"{"access_token":"secret-graph-tok"}"#);
        let got = TEST_TOKEN_ENDPOINT
            .scope(endpoint, graph_token(&client, TEST_TENANT, &secret_creds))
            .await
            .unwrap();
        assert_eq!(got, "secret-graph-tok");
        let form = parse_form(&server.join().unwrap());
        assert_eq!(
            form.get("grant_type").map(String::as_str),
            Some("client_credentials")
        );
        assert_eq!(
            form.get("client_id").map(String::as_str),
            Some(TEST_CLIENT_ID)
        );
        assert_eq!(
            form.get("client_secret").map(String::as_str),
            Some("fixture-client-secret")
        );
        assert_eq!(form.get("scope").map(String::as_str), Some(GRAPH_SCOPE));

        let (arm_endpoint, arm_server) =
            spawn_token_server("200 OK", r#"{"access_token":"secret-arm-tok"}"#);
        let arm_got = TEST_TOKEN_ENDPOINT
            .scope(arm_endpoint, token(&client, TEST_TENANT, &secret_creds))
            .await
            .unwrap();
        assert_eq!(arm_got, "secret-arm-tok");
        let arm_form = parse_form(&arm_server.join().unwrap());
        assert_eq!(arm_form.get("scope").map(String::as_str), Some(ARM_SCOPE));

        // Token endpoint error classification on `graph_token`.
        for (status_line, body, expected) in [
            (
                "400 Bad Request",
                r#"{"error":"invalid_client"}"#,
                AuthError::Refused,
            ),
            (
                "401 Unauthorized",
                r#"{"error":"invalid_grant"}"#,
                AuthError::Refused,
            ),
            (
                "429 Too Many Requests",
                r#"{"error":"temporarily_unavailable"}"#,
                AuthError::Unavailable,
            ),
            (
                "503 Service Unavailable",
                r#"{"error":"server_error"}"#,
                AuthError::Unavailable,
            ),
        ] {
            let (err_endpoint, err_server) = spawn_token_server(status_line, body);
            let err = TEST_TOKEN_ENDPOINT
                .scope(
                    err_endpoint,
                    graph_token(&client, TEST_TENANT, &secret_creds),
                )
                .await;
            let _ = err_server.join().unwrap();
            assert_eq!(err, Err(expected), "status {status_line}");
        }

        // Unreadable secret file returns AuthError::Unreadable without network calls.
        let missing_creds = Credentials::ClientSecret {
            client_id: TEST_CLIENT_ID.to_owned(),
            file: dir.0.join("does-not-exist"),
        };
        assert_eq!(
            graph_token(&client, TEST_TENANT, &missing_creds).await,
            Err(AuthError::Unreadable)
        );

        // 2. ClientCertificate signs a client assertion and sends GRAPH_SCOPE.
        let key_path = dir.0.join("key.pem");
        let cert_path = dir.0.join("cert.pem");
        let generated = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"])
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .args(["-subj", "/CN=open-compliance-auth-test", "-days", "1"])
            .output()
            .unwrap();
        assert!(generated.status.success());
        let pem_path = dir.0.join("combined.pem");
        let pem = std::fs::read_to_string(&key_path).unwrap()
            + &std::fs::read_to_string(&cert_path).unwrap();
        std::fs::write(&pem_path, pem).unwrap();
        let cert_creds = Credentials::ClientCertificate {
            client_id: TEST_CLIENT_ID.to_owned(),
            file: pem_path,
        };

        let (cert_endpoint, cert_server) =
            spawn_token_server("200 OK", r#"{"access_token":"cert-graph-tok"}"#);
        let cert_got = TEST_TOKEN_ENDPOINT
            .scope(
                cert_endpoint,
                graph_token(&client, TEST_TENANT, &cert_creds),
            )
            .await
            .unwrap();
        assert_eq!(cert_got, "cert-graph-tok");
        let cert_form = parse_form(&cert_server.join().unwrap());
        assert_eq!(
            cert_form.get("scope").map(String::as_str),
            Some(GRAPH_SCOPE)
        );
        assert_eq!(
            cert_form.get("client_assertion_type").map(String::as_str),
            Some(shared::ASSERTION_TYPE)
        );
        assert!(
            cert_form
                .get("client_assertion")
                .is_some_and(|jwt| jwt.split('.').count() == 3)
        );

        // 3. AzureCli sends GRAPH_SCOPE via `cli_token_for_scope`.
        let cli_args_file = dir.0.join("cli-args.txt");
        let fake_cli = write_fake_cli(
            &dir,
            "az-graph",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '{{\"accessToken\":\"az-graph-tok\"}}'\n",
                cli_args_file.display()
            ),
        );
        let cli_got = TEST_AZURE_CLI
            .scope(
                fake_cli.to_str().unwrap().to_owned(),
                graph_token(&client, TEST_TENANT, &Credentials::AzureCli),
            )
            .await
            .unwrap();
        assert_eq!(cli_got, "az-graph-tok");
        let cli_args: Vec<String> = std::fs::read_to_string(&cli_args_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(cli_args[3], GRAPH_SCOPE);
    }

    fn fake_jwt(claims: serde_json::Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        format!("{header}.{payload}.sig")
    }

    #[test]
    fn token_identity_extracts_cli_user_or_app_claims_and_falls_back_to_client_id() {
        let user_jwt = fake_jwt(serde_json::json!({
            "upn": "priya@northwind.example",
            "oid": "11111111-1111-4111-8111-111111111111"
        }));
        assert_eq!(
            token_identity(&user_jwt, &Credentials::AzureCli).as_deref(),
            Some("priya@northwind.example")
        );

        let sp_jwt = fake_jwt(serde_json::json!({
            "appid": TEST_CLIENT_ID,
            "oid": "22222222-2222-4222-8222-222222222222"
        }));
        assert_eq!(
            token_identity(&sp_jwt, &Credentials::AzureCli).as_deref(),
            Some(TEST_CLIENT_ID)
        );

        let mi_jwt = fake_jwt(serde_json::json!({
            "oid": "33333333-3333-4333-8333-333333333333"
        }));
        assert_eq!(
            token_identity(&mi_jwt, &Credentials::AzureCli).as_deref(),
            Some("33333333-3333-4333-8333-333333333333")
        );

        assert_eq!(token_identity("opaque-token", &Credentials::AzureCli), None);

        let secret_creds = Credentials::ClientSecret {
            client_id: TEST_CLIENT_ID.to_owned(),
            file: PathBuf::from("/run/secrets/azure-client-secret"),
        };
        assert_eq!(
            token_identity("opaque-token", &secret_creds).as_deref(),
            Some(TEST_CLIENT_ID)
        );
    }
}
