//! The AWS routes against a scratch database, called as the route guard admits an operator.
//! No test calls AWS: a run here stops at "no Region" before its first AWS call, because the
//! connector names no Region and the test process names none either.

use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    Config,
    routes::{configure_schedule, read, run_now, verify},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    route_guard_app::serving,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://localhost:3000";
const ACCOUNT: &str = "111122223333";
const RULES: usize = 55;

/// A run reaches no AWS endpoint only when the test process names no Region or profile, reads
/// no AWS file and never asks instance metadata. `scripts/test-database.sh` runs it so.
fn isolated_from_aws() {
    for variable in ["AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"] {
        let path = std::env::var(variable).unwrap_or_default();
        assert!(
            !path.is_empty() && !std::path::Path::new(&path).exists(),
            "{variable} must point at no file"
        );
    }
    for variable in ["AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE"] {
        assert!(
            std::env::var_os(variable).is_none(),
            "{variable} must be unset"
        );
    }
    assert_eq!(
        std::env::var("AWS_EC2_METADATA_DISABLED").as_deref(),
        Ok("true")
    );
}

async fn pool() -> PgPool {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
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
    Config::from_settings(|key| values.get(key).cloned(), false, true)
        .unwrap()
        .unwrap()
}

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

type Refusal = (StatusCode, Value);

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
    .map_err(|(status, Json(error))| (status, body(error)))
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
    .map_err(|(status, Json(error))| (status, body(error)))
}

async fn scheduled(
    state: &AppState,
    config: &Arc<Config>,
    headers: &HeaderMap,
    workspace: &str,
    enabled: bool,
) -> Value {
    let request = serde_json::from_value(json!({
        "workspaceId": workspace, "memberId": "priya", "intervalHours": 6, "enabled": enabled,
    }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/aws/schedule",
        configure_schedule(
            State(state.clone()),
            Some(Extension(config.clone())),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|Json(connection)| body(connection))
    .map_err(|(status, Json(error))| (status, body(error)))
    .unwrap()
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Run now answers at once with the run in progress; the run then records every test, here
/// as insufficient evidence because no Region is set, with the health it found, and ends its
/// lease.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn run_now_starts_a_run_that_records_every_test_and_the_health_it_found() {
    isolated_from_aws();
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let config = config(&workspace);

    let (status, connection) = started(&state, &config, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(connection["running"], true);
    assert_eq!(connection["schedule"], Value::Null);

    let mut runs = 0;
    for _ in 0..100 {
        runs = count(
            &pool,
            "SELECT count(*) FROM aws_runs WHERE workspace_id = $1",
            &workspace,
        )
        .await;
        if runs > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(runs, 1);
    let connection = shown(&state, &config, &operator).await;
    assert_eq!(connection["running"], false);
    assert_eq!(connection["schedule"], Value::Null);
    assert_eq!(connection["health"], "degraded");
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(connection["latestRun"]["failure"], "regions_unreadable");
    assert_eq!(connection["latestRun"]["complete"], false);
    let tests = connection["tests"].as_array().unwrap();
    assert_eq!(tests.len(), RULES);
    for test in tests {
        assert_eq!(test["latest"]["outcome"], "insufficient_evidence");
    }
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1",
            &workspace,
        )
        .await,
        i64::try_from(RULES).unwrap()
    );
    // Each receipt exports and replays offline to the outcome it recorded, the tests that
    // read every Region included although no Region was listed.
    let check_ids: Vec<String> =
        sqlx::query_scalar("SELECT check_id FROM connector_check_records WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap();
    for check_id in check_ids {
        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(json!({ "workspaceId": workspace })).unwrap();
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
        .map_err(|err| err.status())
        .unwrap();
        assert_eq!(exported.status(), StatusCode::OK, "{check_id}");
        let digest = exported.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
            .await
            .unwrap();
        let replayed = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(replayed.check_id, check_id);
        assert_eq!(
            replayed.outcome,
            crate::connector_contract::Outcome::InsufficientEvidence
        );
    }
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'aws'",
            &workspace,
        )
        .await,
        1
    );

    // The lease ended with the run, so the next Run now starts again.
    let (status, _) = started(&state, &config, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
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

/// Reading a disconnected AWS connector reports `disconnected: true` and hides `nextRunAt`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn read_reports_disconnected_and_hides_next_run_at() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let config = config(&workspace);

    let on = scheduled(&state, &config, &operator, &workspace, true).await;
    assert_eq!(on["disconnected"], false);
    assert!(on["schedule"]["nextRunAt"].is_string());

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

    let connection = shown(&state, &config, &operator).await;
    assert_eq!(connection["disconnected"], true);
    assert_eq!(connection["schedule"]["enabled"], true);
    assert_eq!(connection["schedule"]["nextRunAt"], Value::Null);
}

/// Turning the schedule on makes a run due now; turning it off hides the next run; each save
/// records its event.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_schedule_turns_on_and_off_and_records_each_change() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let config = config(&workspace);
    let due_now = || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT next_due_at <= statement_timestamp() FROM aws_check_schedules
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    let on = scheduled(&state, &config, &operator, &workspace, true).await;
    assert_eq!(on["schedule"]["enabled"], true);
    assert_eq!(on["schedule"]["intervalHours"], 6);
    assert!(on["schedule"]["nextRunAt"].is_string());
    assert!(due_now().await);

    let off = scheduled(&state, &config, &operator, &workspace, false).await;
    assert_eq!(off["schedule"]["enabled"], false);
    assert_eq!(off["schedule"]["nextRunAt"], Value::Null);

    // Saved again while on, the schedule keeps the earlier of its due time and one interval on.
    sqlx::query(
        "UPDATE aws_check_schedules SET enabled = true,
             next_due_at = statement_timestamp() + interval '2 hours' WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    scheduled(&state, &config, &operator, &workspace, true).await;
    let kept: bool = sqlx::query_scalar(
        "SELECT next_due_at <= statement_timestamp() + interval '2 hours'
                AND next_due_at > statement_timestamp() FROM aws_check_schedules
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(kept);

    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'aws_schedule_configured'",
            &workspace,
        )
        .await,
        3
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

    let request = || {
        Ok(Json(
            serde_json::from_value(json!({ "workspaceId": other, "memberId": "sam" })).unwrap(),
        ))
    };
    let missing = |with: Option<Arc<Config>>| {
        let state = state.clone();
        let foreign = foreign.clone();
        async move {
            let verified = serving(
                &state.access,
                Method::POST,
                "/connectors/aws/verify",
                verify(
                    State(state.clone()),
                    with.clone().map(Extension),
                    foreign.clone(),
                    request(),
                ),
            )
            .await
            .err()
            .map(|(status, Json(error))| (status, body(error)));
            let ran = serving(
                &state.access,
                Method::POST,
                "/connectors/aws/runs",
                run_now(
                    State(state.clone()),
                    with.map(Extension),
                    foreign.clone(),
                    request(),
                ),
            )
            .await
            .err()
            .map(|(status, Json(error))| (status, body(error)));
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
}
