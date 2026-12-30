//! Synthetic Snowflake SQL API v2 server and RSA key-pair fixture builders for tests.

use std::{
    collections::HashMap,
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use open_compliance_connectors::token_account::test_support::{
    OwnAccounts, SigningKeys, asks_host,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::client::rsa_spki_fingerprint_b64;

pub const ACCOUNT: &str = "ACME-PROD";
pub const USER: &str = "OPEN_COMPLIANCE_READER";
pub const ROLE: &str = "OPEN_COMPLIANCE_READER";
pub const WAREHOUSE: &str = "COMPLIANCE_WH";

pub struct TestKeyPair {
    pub pkcs8_pem: String,
    pub public_pem: String,
}

pub fn test_rsa_keypair() -> &'static TestKeyPair {
    static PAIR: OnceLock<TestKeyPair> = OnceLock::new();
    PAIR.get_or_init(|| {
        let priv_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey must succeed");
        assert!(priv_out.status.success());
        use std::io::Write;
        let mut child = Command::new("openssl")
            .args(["pkey", "-pubout"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("openssl pkey -pubout must spawn");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&priv_out.stdout)
            .unwrap();
        let pub_out = child.wait_with_output().unwrap();
        assert!(pub_out.status.success());
        TestKeyPair {
            pkcs8_pem: String::from_utf8(priv_out.stdout).unwrap(),
            public_pem: String::from_utf8(pub_out.stdout).unwrap(),
        }
    })
}

pub fn write_test_key_file(dir: &tempfile::TempDir) -> PathBuf {
    let path = dir.path().join("snowflake_key.p8");
    std::fs::write(&path, &test_rsa_keypair().pkcs8_pem).unwrap();
    path
}

#[derive(Clone)]
pub struct ScriptedResult {
    pub status: StatusCode,
    pub body: Value,
}

impl ScriptedResult {
    pub fn ok_table(columns: &[&str], rows: Vec<Vec<Value>>) -> Self {
        let row_type: Vec<Value> = columns.iter().map(|c| json!({ "name": c })).collect();
        Self {
            status: StatusCode::OK,
            body: json!({
                "resultSetMetaData": {
                    "rowType": row_type,
                    "partitionInfo": [{ "rowCount": rows.len() }]
                },
                "data": rows
            }),
        }
    }

    pub fn sql_error(status: StatusCode, code: &str, sql_state: &str, message: &str) -> Self {
        Self {
            status,
            body: json!({
                "code": code,
                "sqlState": sql_state,
                "message": message
            }),
        }
    }
}

#[derive(Default)]
struct ServerState {
    verify_jwt: bool,
    roles_response: Option<ScriptedResult>,
    users_response: Option<ScriptedResult>,
    grants_response: Option<ScriptedResult>,
    login_history_response: Option<ScriptedResult>,
    statements_seen: Vec<String>,
    partitions: HashMap<(String, usize), Value>,
}

/// Synthetic Snowflake SQL API v2 server enforcing RS256 `KEYPAIR_JWT` verification.
pub struct FakeSnowflake {
    origin: Url,
    state: Arc<Mutex<ServerState>>,
}

impl FakeSnowflake {
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(ServerState {
            verify_jwt: true,
            roles_response: Some(ScriptedResult::ok_table(
                &["SECURITY_VIEWER"],
                vec![vec![json!("true")]],
            )),
            users_response: Some(ScriptedResult::ok_table(
                &[
                    "USER_ID",
                    "NAME",
                    "LOGIN_NAME",
                    "DISPLAY_NAME",
                    "EMAIL",
                    "TYPE",
                    "DISABLED",
                    "DELETED_ON",
                    "HAS_MFA",
                    "EXT_AUTHN_DUO",
                    "BYPASS_MFA_UNTIL",
                    "HAS_PASSWORD",
                    "LAST_SUCCESS_LOGIN",
                ],
                vec![vec![
                    json!("1"),
                    json!("ALICE"),
                    json!("ALICE@EXAMPLE.COM"),
                    json!("Alice"),
                    json!("alice@example.com"),
                    json!("PERSON"),
                    json!("false"),
                    Value::Null,
                    json!("true"),
                    json!("false"),
                    Value::Null,
                    json!("true"),
                    json!("2026-12-10T10:00:00Z"),
                ]],
            )),
            grants_response: Some(ScriptedResult::ok_table(
                &["ROLE", "GRANTEE_NAME", "GRANTED_TO"],
                vec![vec![json!("ACCOUNTADMIN"), json!("ALICE"), json!("USER")]],
            )),
            login_history_response: Some(ScriptedResult::ok_table(
                &[
                    "USER_NAME",
                    "EVENT_TIMESTAMP",
                    "FIRST_AUTHENTICATION_FACTOR",
                    "SECOND_AUTHENTICATION_FACTOR",
                ],
                vec![vec![
                    json!("ALICE"),
                    json!("2026-12-10T10:00:00Z"),
                    json!("PASSWORD"),
                    json!("TOTP"),
                ]],
            )),
            statements_seen: Vec::new(),
            partitions: HashMap::new(),
        }));

        #[derive(Deserialize)]
        struct StmtBody {
            statement: String,
            #[serde(default)]
            database: Option<String>,
            #[serde(default)]
            parameters: Option<Value>,
        }

        let handle = |State(state): State<Arc<Mutex<ServerState>>>,
                      method: Method,
                      uri: Uri,
                      headers: HeaderMap,
                      body: Bytes| async move {
            let path = uri.path();
            if method == Method::GET
                && let Some(handle) = path.strip_prefix("/api/v2/statements/")
            {
                let part: usize = uri
                    .query()
                    .and_then(|q| {
                        q.split('&')
                            .filter_map(|pair| pair.strip_prefix("partition="))
                            .next()
                    })
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let guard = state.lock().unwrap();
                return match guard.partitions.get(&(handle.to_owned(), part)) {
                    Some(body) => (StatusCode::OK, Json(body.clone())),
                    None => (
                        StatusCode::NOT_FOUND,
                        Json(json!({ "message": "missing partition" })),
                    ),
                };
            }
            if method != Method::POST || path != "/api/v2/statements" {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "message": "not found" })),
                );
            }
            let Ok(body) = serde_json::from_slice::<StmtBody>(&body) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "message": "invalid statement body" })),
                );
            };
            let verify_jwt = {
                let mut guard = state.lock().unwrap();
                guard.statements_seen.push(body.statement.clone());
                guard.verify_jwt
            };
            if verify_jwt {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let Some(jwt) = auth.strip_prefix("Bearer ") else {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "message": "missing jwt" })),
                    );
                };
                let mut val = Validation::new(Algorithm::RS256);
                val.validate_exp = false;
                if decode::<Value>(
                    jwt,
                    &DecodingKey::from_rsa_pem(test_rsa_keypair().public_pem.as_bytes()).unwrap(),
                    &val,
                )
                .is_err()
                {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "message": "invalid jwt" })),
                    );
                }
                if headers
                    .get("x-snowflake-authorization-token-type")
                    .and_then(|v| v.to_str().ok())
                    != Some("KEYPAIR_JWT")
                {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "message": "missing token type" })),
                    );
                }
            }

            let guard = state.lock().unwrap();
            let res = if body.statement.contains("IS_DATABASE_ROLE_IN_SESSION") {
                match guard.roles_response.clone() {
                    // Emulate real Snowflake: IS_DATABASE_ROLE_IN_SESSION('<string_literal>')
                    // evaluates to FALSE for database-qualified literals or wrong session database.
                    Some(r)
                        if r.status == StatusCode::OK
                            && (body.database.as_deref() != Some("SNOWFLAKE")
                                || body.statement.contains("'SNOWFLAKE.")) =>
                    {
                        Some(ScriptedResult::ok_table(
                            &["SECURITY_VIEWER"],
                            vec![vec![json!("false")]],
                        ))
                    }
                    other => other,
                }
            } else if body.statement.contains("ACCOUNT_USAGE.USERS") {
                guard.users_response.clone()
            } else if body.statement.contains("ACCOUNT_USAGE.GRANTS_TO_USERS") {
                guard.grants_response.clone()
            } else if body.statement.contains("ACCOUNT_USAGE.LOGIN_HISTORY") {
                guard.login_history_response.clone()
            } else {
                None
            };
            let tzhtzm = body.parameters.as_ref().is_some_and(|params| {
                ["TIMESTAMP_LTZ_OUTPUT_FORMAT", "TIMESTAMP_OUTPUT_FORMAT"]
                    .iter()
                    .filter_map(|k| params.get(*k).and_then(Value::as_str))
                    .any(|fmt| fmt.contains("TZHTZM"))
            });
            match res {
                Some(mut r) => {
                    if tzhtzm
                        && r.status == StatusCode::OK
                        && let Some(rows) = r.body.get_mut("data").and_then(Value::as_array_mut)
                    {
                        for row in rows {
                            if let Some(cells) = row.as_array_mut() {
                                for cell in cells {
                                    if let Some(s) = cell.as_str()
                                        && let Ok(dt) = DateTime::parse_from_rfc3339(s)
                                    {
                                        *cell = json!(
                                            dt.with_timezone(&Utc)
                                                .format("%Y-%m-%dT%H:%M:%S%.3f+0000")
                                                .to_string()
                                        );
                                    }
                                }
                            }
                        }
                    }
                    (r.status, Json(r.body))
                }
                None => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "message": "unexpected SQL statement" })),
                ),
            }
        };

        let app = handle.with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });

        Self {
            origin: Url::parse(&format!("http://{addr}")).unwrap(),
            state,
        }
    }

    pub fn origin(&self) -> Url {
        self.origin.clone()
    }

    pub fn set_roles(&self, res: ScriptedResult) {
        self.state.lock().unwrap().roles_response = Some(res);
    }

    pub fn set_users(&self, res: ScriptedResult) {
        self.state.lock().unwrap().users_response = Some(res);
    }

    pub fn set_grants(&self, res: ScriptedResult) {
        self.state.lock().unwrap().grants_response = Some(res);
    }

    pub fn set_login_history(&self, res: ScriptedResult) {
        self.state.lock().unwrap().login_history_response = Some(res);
    }

    pub fn statements_seen(&self) -> Vec<String> {
        self.state.lock().unwrap().statements_seen.clone()
    }
}

pub fn user_row(
    name: &str,
    email: Option<&str>,
    user_type: &str,
    disabled: bool,
    has_mfa: bool,
    has_password: bool,
    last_login: Option<DateTime<Utc>>,
) -> Vec<Value> {
    vec![
        json!(format!("id-{name}")),
        json!(name),
        json!(name),
        json!(name),
        email.map_or(Value::Null, |e| json!(e)),
        json!(user_type),
        json!(if disabled { "true" } else { "false" }),
        Value::Null,
        json!(if has_mfa { "true" } else { "false" }),
        json!("false"),
        Value::Null,
        json!(if has_password { "true" } else { "false" }),
        last_login.map_or(Value::Null, |ts| json!(ts.to_rfc3339())),
    ]
}

/// Snowflake names a key pair by the fingerprint of its public key, which every token signed with it
/// carries.
pub const KEYS: SigningKeys = SigningKeys {
    name: rsa_spki_fingerprint_b64,
    signer: |jwt| {
        let claims = URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1)?).ok()?;
        let claims: Value = serde_json::from_slice(&claims).ok()?;
        let (_, fingerprint) = claims["iss"].as_str()?.split_once(".SHA256:")?;
        Some(fingerprint.to_owned())
    },
};

/// Starts a synthetic Snowflake that has `accounts` only, each at the host name of its own and none
/// with a user yet. Returns its origin.
pub async fn serve_own(accounts: OwnAccounts) -> Url {
    async fn answer(
        State(accounts): State<OwnAccounts>,
        headers: HeaderMap,
        statement: String,
    ) -> Response {
        let Some(account) = accounts.opened_by(&headers).await else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        let host = format!("{}.snowflakecomputing.com", account.to_ascii_lowercase());
        if !asks_host(&headers, &host) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let table = if statement.contains("IS_DATABASE_ROLE_IN_SESSION") {
            ScriptedResult::ok_table(&["SECURITY_VIEWER"], vec![vec![json!("true")]])
        } else {
            // What the connector needs of its three views.
            let columns = [
                "NAME",
                "HAS_MFA",
                "DISABLED",
                "HAS_PASSWORD",
                "ROLE",
                "GRANTEE_NAME",
                "USER_NAME",
                "EVENT_TIMESTAMP",
            ];
            ScriptedResult::ok_table(&columns, Vec::new())
        };
        Json(table.body).into_response()
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        axum::serve(listener, answer.with_state(accounts).into_make_service())
            .await
            .unwrap();
    });
    origin
}
