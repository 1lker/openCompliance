//! The AWS routes against a scratch database, called as the route guard admits an operator.
//! No test calls AWS: a run here stops at "no Region" before its first AWS call, because the
//! connector names no Region and the test process names none either.

use std::{collections::HashMap, sync::Arc};

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    routes::{read, remove_account, run_now, verify},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    route_guard_app::serving,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://localhost:3000";
const ACCOUNT: &str = "111122223333";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env(DATABASE).await
}

fn app_state(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    }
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

/// The connector of `workspace`, with no role and no Region of its own.
fn config(workspace: &str) -> Arc<Config> {
    let values = HashMap::from([
        ("OPEN_COMPLIANCE_AWS_WORKSPACE", workspace.to_owned()),
        ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", ACCOUNT.to_owned()),
    ]);
    Config::from_settings(|key| values.get(key).cloned(), false)
        .unwrap()
        .unwrap()
}

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

type Refusal = (StatusCode, Value);

fn refusal(error: crate::AppError) -> Refusal {
    (error.status(), json!({ "error": error.code() }))
}

async fn shown(state: &AppState, config: &Arc<Config>, headers: &HeaderMap) -> Value {
    serving(
        &state.access,
        Method::GET,
        "/connectors/aws",
        read(
            State(state.clone()),
            Some(Extension(config.clone())),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| body(connection))
    .map_err(refusal)
    .unwrap()
}

async fn started(
    state: &AppState,
    config: &Arc<Config>,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Result<(StatusCode, Value), Refusal> {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/aws/runs",
        run_now(
            State(state.clone()),
            Some(Extension(config.clone())),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|(status, Json(connection))| (status, body(connection)))
    .map_err(refusal)
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// While a scheduled run holds the lease, Run now answers 409 and records nothing.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn run_now_refuses_while_a_scheduled_run_holds_the_lease() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let config = config(&workspace);
    sqlx::query(
        "INSERT INTO aws_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, lease_until, claim_fence,
              updated_by_member_id)
         VALUES ($1, 24, true, statement_timestamp() + interval '24 hours',
                 statement_timestamp() + interval '170 seconds', 1, 'priya')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let refused = started(&state, &config, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(refused.0, StatusCode::CONFLICT);
    assert_eq!(refused.1["error"], "aws_run_in_progress");
    assert_eq!(shown(&state, &config, &operator).await["running"], true);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM aws_runs WHERE workspace_id = $1",
            &workspace,
        )
        .await,
        0
    );
}

/// A connector disconnected in the inventory starts no run.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn run_now_refuses_a_disconnected_connector() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let config = config(&workspace);
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at,
              updated_by_member_id)
         VALUES ($1, 'aws', ARRAY[$2], 'priya', statement_timestamp(), 'priya')",
    )
    .bind(&workspace)
    .bind(ACCOUNT)
    .execute(&pool)
    .await
    .unwrap();

    let refused = started(&state, &config, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(refused.0, StatusCode::CONFLICT);
    assert_eq!(refused.1["error"], "connector_disconnected");
    let connection = shown(&state, &config, &operator).await;
    assert_eq!(connection["running"], false);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM aws_check_schedules WHERE workspace_id = $1",
            &workspace,
        )
        .await,
        0
    );
}

/// The connector of one workspace reads as not set up in another, and its writers answer
/// there exactly like a workspace with no connector.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspace_reads_as_not_configured() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let foreign = session(&pool, &other, "sam", Role::Operator).await;
    let config = config(&workspace);

    let connection = shown(&state, &config, &foreign).await;
    assert_eq!(connection["configured"], false);
    assert_eq!(connection["accountId"], Value::Null);
    assert_eq!(connection["latestRun"], Value::Null);

    fn request<T: serde::de::DeserializeOwned>(workspace: &str, member: &str) -> Json<T> {
        Json(
            serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }))
                .unwrap(),
        )
    }
    let missing = |with: Option<Arc<Config>>| {
        let state = state.clone();
        let foreign = foreign.clone();
        let other = other.clone();
        async move {
            let verified = serving(
                &state.access,
                Method::POST,
                "/connectors/aws/verify",
                verify(
                    State(state.clone()),
                    with.clone().map(Extension),
                    foreign.clone(),
                    Ok(request(&other, "sam")),
                ),
            )
            .await
            .err()
            .map(refusal);
            let ran = serving(
                &state.access,
                Method::POST,
                "/connectors/aws/runs",
                run_now(
                    State(state.clone()),
                    with.map(Extension),
                    foreign.clone(),
                    Ok(request(&other, "sam")),
                ),
            )
            .await
            .err()
            .map(refusal);
            (verified, ran)
        }
    };
    let (verified, ran) = missing(Some(config.clone())).await;
    let (verified_none, ran_none) = missing(None).await;
    assert_eq!(
        verified.as_ref().map(|(status, _)| *status),
        Some(StatusCode::NOT_FOUND)
    );
    assert_eq!(verified, verified_none);
    assert_eq!(ran, ran_none);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM aws_check_schedules WHERE workspace_id = $1",
            &other,
        )
        .await,
        0
    );

    // An added account is named and unread until a run reads it. Another workspace cannot remove
    // it, and removing it clears its external ID and stops its results counting.
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    sqlx::query(
        "INSERT INTO aws_accounts
             (workspace_id, account_id, name, role_arn, external_id, added_by_member_id)
         VALUES ($1, '444455556666', 'Production',
                 'arn:aws:iam::444455556666:role/OpenComplianceRead', 'synthetic-id', 'priya')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let connection = shown(&state, &config, &operator).await;
    assert_eq!(connection["accounts"][1]["name"], "Production");
    assert_eq!(connection["accounts"][1]["latestRun"], Value::Null);
    assert!(!connection.to_string().contains("synthetic-id"));
    let remove = |headers: HeaderMap, workspace: String, member: &'static str| {
        let (state, config) = (state.clone(), config.clone());
        async move {
            serving(
                &state.access,
                Method::POST,
                "/connectors/aws/accounts/{accountId}/remove",
                remove_account(
                    State(state.clone()),
                    Some(Extension(config)),
                    headers,
                    Ok(Path("444455556666".to_owned())),
                    Ok(request(&workspace, member)),
                ),
            )
            .await
            .map(|Json(connection)| body(connection))
            .map_err(refusal)
        }
    };
    let refused = remove(foreign, other, "sam").await.unwrap_err();
    assert_eq!(refused.0, StatusCode::NOT_FOUND);
    let connection = remove(operator.clone(), workspace.clone(), "priya")
        .await
        .unwrap();
    assert_eq!(connection["accounts"].as_array().unwrap().len(), 1);
    let removed = "SELECT count(*) FROM aws_accounts
         WHERE workspace_id = $1 AND removed_at IS NOT NULL AND external_id IS NULL";
    assert_eq!(count(&pool, removed, &workspace).await, 1);

    // Removing AWS itself removes the added accounts too: a later setup must not read them unasked.
    sqlx::query(
        "UPDATE aws_accounts SET removed_at = NULL, removed_by_member_id = NULL,
             external_id = 'synthetic-id' WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_settings (provider, setting, value, updated_by_member_id)
         VALUES ('aws', 'OPEN_COMPLIANCE_AWS_ACCOUNT_ID', $1, 'priya') ON CONFLICT DO NOTHING",
    )
    .bind(ACCOUNT)
    .execute(&pool)
    .await
    .unwrap();
    let mut request = axum::http::Request::builder()
        .method(Method::PUT)
        .uri("/api/connectors/aws/settings")
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(
            json!({ "changes": [{ "key": "OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "value": null }] })
                .to_string(),
        ))
        .unwrap();
    request.headers_mut().extend(operator);
    let response = crate::app(state, std::path::Path::new("unused"))
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(count(&pool, removed, &workspace).await, 1);
}
