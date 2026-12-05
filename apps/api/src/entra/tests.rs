//! Router tests of the Microsoft Entra ID connector: who may read and run it, another
//! workspace's connector, the stored result per account, the offline replay of its receipt and
//! the credential staying out of every response. No test calls Microsoft.

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, Method, StatusCode, header},
};
use chrono::Utc;
use sqlx::PgPool;

use crate::{
    ApiFailure, AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::Provider,
    entra::{
        Config, Credentials,
        auth::AuthError,
        collect::{Held, Holding, PrincipalKind, Read, Registration, Snapshot, User},
        routes::{Connection, RunStarted, ScheduleRequest, configure_schedule, read, run_now},
        rules, run, schedule,
    },
    route_guard_app::serving,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://localhost:3000";
const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const PRIYA: &str = "0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01";
const GLOBAL_ADMIN: &str = "62e90394-69f5-4237-9190-012177145e10";
const SECRET_FILE: &str = "/nonexistent/open-compliance-entra-secret";
const CLIENT: &str = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";

type Settings = Option<Extension<Arc<Config>>>;

async fn read_as(
    state: &AppState,
    settings: Settings,
    headers: HeaderMap,
) -> Result<Json<Connection>, ApiFailure> {
    let call = read(State(state.clone()), settings, headers);
    serving(&state.access, Method::GET, "/connectors/entra", call).await
}

async fn run_as(
    state: &AppState,
    settings: Settings,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<RunStarted>), ApiFailure> {
    let call = run_now(State(state.clone()), settings, headers);
    serving(&state.access, Method::POST, "/connectors/entra/runs", call).await
}

async fn schedule_as(
    state: &AppState,
    settings: Settings,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, ApiFailure> {
    let call = configure_schedule(State(state.clone()), settings, headers, payload);
    serving(
        &state.access,
        Method::PUT,
        "/connectors/entra/schedule",
        call,
    )
    .await
}

async fn session(pool: &PgPool, workspace: &str, member: &str, role: Role) -> HeaderMap {
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, role, None)
        .await
        .unwrap();
    let token = access::random_token().unwrap();
    let digest = access::digest_token(&token).unwrap();
    sqlx::query("INSERT INTO sessions(digest, workspace_id, member_id) VALUES ($1, $2, $3)")
        .bind(digest.as_slice())
        .bind(workspace)
        .bind(member)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("oc_loopback_session={token}").parse().unwrap(),
    );
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers
}

fn without_origin(headers: &HeaderMap) -> HeaderMap {
    let mut headers = headers.clone();
    headers.remove(header::ORIGIN);
    headers
}

fn status<T>(result: Result<T, (StatusCode, axum::Json<crate::ApiError>)>) -> Option<StatusCode> {
    result.err().map(|(status, _)| status)
}

fn every(hours: i32, enabled: bool) -> Result<Json<ScheduleRequest>, JsonRejection> {
    Ok(Json(
        serde_json::from_value(serde_json::json!({ "intervalHours": hours, "enabled": enabled }))
            .unwrap(),
    ))
}

async fn setup() -> (PgPool, AppState) {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let state = AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    };
    (pool, state)
}

fn settings_for(workspace: &str) -> Arc<Config> {
    Arc::new(Config {
        workspace: workspace.to_owned(),
        tenant_id: TENANT.into(),
        accounts: vec![PRIYA.into()],
        credentials: Credentials::ClientSecret {
            client_id: CLIENT.into(),
            file: SECRET_FILE.into(),
        },
    })
}

fn observed<T>(value: T) -> Read<T> {
    Read {
        value: Ok(value),
        observed_at: Utc::now(),
    }
}

/// A tenant where the one selected administrator is MFA capable and security defaults are on.
fn compliant() -> Snapshot {
    Snapshot {
        tenant_id: TENANT.into(),
        roles: observed(BTreeMap::new()),
        active: observed(vec![Holding {
            principal_id: PRIYA.into(),
            kind: PrincipalKind::User,
            display_name: Some("Priya Shah".into()),
            role_id: GLOBAL_ADMIN.into(),
            held: Held::Active,
        }]),
        eligible: observed(Vec::new()),
        via_groups: observed(Vec::new()),
        users: BTreeMap::from([(
            PRIYA.to_owned(),
            observed(Some(User {
                display_name: Some("Priya Shah".into()),
                user_principal_name: Some("priya.shah@northwind.example".into()),
                enabled: Some(true),
                guest: false,
            })),
        )]),
        registration: BTreeMap::from([(
            PRIYA.to_owned(),
            observed(Some(Registration {
                registered: true,
                capable: true,
                methods: vec!["microsoftAuthenticatorPush".into()],
            })),
        )]),
        security_defaults: observed(true),
        policies: observed(Vec::new()),
    }
}

async fn requested(pool: &PgPool, settings: &Config) -> schedule::Claim {
    let mut tx = pool.begin().await.unwrap();
    let claim = schedule::claim_requested(&mut tx, settings, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    claim
}

fn json<T: serde::Serialize>(result: Result<Json<T>, ApiFailure>) -> serde_json::Value {
    serde_json::to_value(result.map_err(|(status, _)| status).unwrap().0).unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_the_workspace_operator_reads_and_runs_and_the_result_shows_each_account() {
    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let reviewer = session(&pool, &workspace, "omar", Role::Reviewer).await;
    let tester = session(&pool, &workspace, "lena", Role::Tester).await;
    let participant = session(&pool, &workspace, "ines", Role::Participant).await;
    let foreign = session(&pool, &other, "sam", Role::Operator).await;
    let settings = settings_for(&workspace);
    let with = || Some(Extension(settings.clone()));

    for refused in [&reviewer, &tester, &participant] {
        assert_eq!(
            status(read_as(&state, with(), refused.clone()).await),
            Some(crate::route_guard::WRONG_ROLE)
        );
        assert_eq!(
            status(run_as(&state, with(), refused.clone()).await),
            Some(crate::route_guard::WRONG_ROLE)
        );
        assert_eq!(
            status(schedule_as(&state, with(), refused.clone(), every(24, true)).await),
            Some(crate::route_guard::WRONG_ROLE)
        );
    }
    // Another workspace's operator sees no connection and cannot act on it.
    let seen = json(read_as(&state, with(), foreign.clone()).await);
    assert_eq!(seen["configured"], false);
    assert!(seen["tenantId"].is_null());
    assert_eq!(
        status(run_as(&state, with(), foreign.clone()).await),
        Some(StatusCode::NOT_FOUND)
    );
    assert_eq!(
        status(schedule_as(&state, with(), foreign.clone(), every(24, true)).await),
        Some(StatusCode::NOT_FOUND)
    );
    // Writes need the application origin.
    assert_eq!(
        status(run_as(&state, with(), without_origin(&operator)).await),
        Some(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        status(schedule_as(&state, with(), operator.clone(), every(0, true)).await),
        Some(StatusCode::BAD_REQUEST)
    );
    let saved = json(schedule_as(&state, with(), operator.clone(), every(24, true)).await);
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert!(!saved["nextRunAt"].is_null());

    // A run records one check for the tenant and the outcome per account.
    let claim = schedule::claim_due(&pool, &settings)
        .await
        .unwrap()
        .unwrap();
    let result = run::result_of(&compliant(), &settings);
    let summary = run::record_run(&pool, &settings, &claim, &result, false)
        .await
        .unwrap();
    assert!(summary.complete());
    let view = json(read_as(&state, with(), operator.clone()).await);
    assert_eq!(view["result"]["result"], "passed");
    let accounts = view["result"]["evidence"]["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["displayName"], "Priya Shah");
    assert_eq!(accounts[0]["capability"], "capable");
    assert_eq!(accounts[0]["enforcement"], "enforced");
    assert_eq!(accounts[0]["enforcedBy"], "security_defaults");
    assert_eq!(view["health"], "verified");
    // A second run while one is in progress is refused; the finished run admits a new one.
    let (code, _) = run_as(&state, with(), operator.clone())
        .await
        .map_err(|(status, _)| status)
        .unwrap();
    assert_eq!(code, StatusCode::ACCEPTED);
    assert_eq!(
        status(run_as(&state, with(), operator.clone()).await),
        Some(StatusCode::CONFLICT)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_entra_receipt_is_exported_and_replays_offline() {
    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let settings = settings_for(&workspace);
    let claim = requested(&pool, &settings).await;
    let result = run::result_of(&compliant(), &settings);
    run::record_run(&pool, &settings, &claim, &result, false)
        .await
        .unwrap();
    let check_id: String = sqlx::query_scalar(
        "SELECT check_id FROM connector_check_records
         WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(&workspace)
    .bind(Provider::Entra.as_str())
    .fetch_one(&pool)
    .await
    .unwrap();
    let payload: crate::checks::export::ExportRequest =
        serde_json::from_value(serde_json::json!({ "workspaceId": workspace })).unwrap();
    let exported = serving(
        &state.access,
        Method::POST,
        "/checks/{id}/connector-record",
        crate::connector_record::export(
            State(state.clone()),
            axum::extract::Path(check_id.clone()),
            operator.clone(),
            Ok(Json(payload)),
        ),
    )
    .await
    .map_err(|(status, _)| status)
    .unwrap();
    assert_eq!(exported.status(), StatusCode::OK);
    let digest = exported.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
        .await
        .unwrap();
    let receipt = String::from_utf8(bytes.to_vec()).unwrap();
    // Every fact carries the time it was read.
    assert!(receipt.contains(&format!("account:{PRIYA}:registration")));
    assert!(receipt.contains("observedAt"));
    assert!(!receipt.contains(SECRET_FILE));
    let replayed = crate::connector_contract::portable::verify(
        &bytes[..],
        &digest,
        crate::test_catalog::replayable_rules(),
    )
    .unwrap();
    assert_eq!(replayed.check_id, check_id);
    assert_eq!(replayed.outcome, crate::connector_contract::Outcome::Passed);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn no_client_secret_or_certificate_key_reaches_a_response_or_a_receipt() {
    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let directory = tempfile::tempdir().unwrap();
    let secret = "northwind-entra-client-secret-value";
    let key = "-----BEGIN PRIVATE KEY-----\nnorthwindentrakeymaterial\n-----END PRIVATE KEY-----";
    let secret_file = directory.path().join("entra-secret");
    let key_file = directory.path().join("entra.pem");
    std::fs::write(&secret_file, secret).unwrap();
    std::fs::write(&key_file, key).unwrap();
    for credentials in [
        Credentials::ClientSecret {
            client_id: CLIENT.into(),
            file: secret_file.clone(),
        },
        Credentials::ClientCertificate {
            client_id: CLIENT.into(),
            file: key_file.clone(),
        },
    ] {
        let settings = Arc::new(Config {
            workspace: workspace.clone(),
            tenant_id: TENANT.into(),
            accounts: vec![PRIYA.into()],
            credentials,
        });
        let claim = requested(&pool, &settings).await;
        // A credential that was refused records insufficient evidence and names no secret.
        let result = run::unread(&settings, AuthError::Refused);
        run::record_run(&pool, &settings, &claim, &result, true)
            .await
            .unwrap();
        let view = serde_json::to_string(&json(
            read_as(&state, Some(Extension(settings.clone())), operator.clone()).await,
        ))
        .unwrap();
        let records: Vec<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(record) FROM connector_check_records record
             WHERE workspace_id = $1 AND provider = $2",
        )
        .bind(&workspace)
        .bind(Provider::Entra.as_str())
        .fetch_all(&pool)
        .await
        .unwrap();
        let evidence: Vec<serde_json::Value> = sqlx::query_scalar(
            "SELECT evidence FROM entra_runs WHERE workspace_id = $1 AND evidence IS NOT NULL",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        let stored = serde_json::to_string(&(records, evidence)).unwrap();
        for leaked in [secret, "northwindentrakeymaterial", "PRIVATE KEY"] {
            assert!(!view.contains(leaked));
            assert!(!stored.contains(leaked));
        }
        assert!(view.contains("\"result\":\"insufficient_evidence\""));
        assert_eq!(rules::RULE.id, "microsoft-entra-id-admin-mfa");
    }
}
