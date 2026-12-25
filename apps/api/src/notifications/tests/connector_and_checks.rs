//! Integration tests for connector health degradation/revocation alerts (`connector_attention`)
//! and batched failed/insufficient-evidence check alerts (`check_failed`) written to the
//! transactional `notification_events` outbox (IAN-853, NOTIF-5).

use std::{collections::BTreeSet, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Duration, Utc};
use open_compliance_core::notification_events::{
    NotificationCategory, NotificationEventKind, RecipientScope,
};
use open_compliance_google_workspace::{AccountObservation, Scope, SourceError};
use serde_json::{Value, json};
use sqlx::{PgPool, types::Json as DbJson};
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, DEMO_WORKSPACE, Role},
    azure,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target, google,
        health::{self, HealthChange, HealthState},
        store::{self, CheckAlertSubject, emit_check_failed_if_eligible},
    },
};

const TEST_DB_ENV: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";

const RULE_A: RuleIdentity = RuleIdentity {
    id: "aws.s3-encryption",
    version: "aws.s3-encryption@1",
    provider: Provider::Aws,
    permissions: &["s3:GetBucketEncryption"],
    check_prefix: "aws-s3-encryption",
    record_addressed: true,
    title: "S3 bucket encryption enabled",
    statement: "Every S3 bucket must enforce default encryption.",
};

#[derive(Debug, sqlx::FromRow)]
struct OutboxRow {
    event_kind: String,
    category: String,
    dedupe_key: String,
    batch_key: Option<String>,
    actor_member_id: Option<String>,
    target_kind: String,
    target_id: String,
    target_title: String,
    link_path: String,
    recipient_scope: DbJson<RecipientScope>,
    payload: DbJson<Value>,
}

async fn connect() -> PgPool {
    crate::test_support::connect_and_migrate_env(TEST_DB_ENV).await
}

async fn new_workspace(pool: &PgPool) -> String {
    let workspace = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(pool)
        .await
        .unwrap();
    workspace
}

async fn outbox_rows(pool: &PgPool, workspace: &str) -> Vec<OutboxRow> {
    sqlx::query_as(
        "SELECT event_kind, category, dedupe_key, batch_key, actor_member_id,
                target_kind, target_id, target_title, link_path, recipient_scope, payload
         FROM notification_events
         WHERE workspace_id = $1
         ORDER BY id ASC",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn test_app(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn login(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn call_session(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(header::COOKIE, cookie);
    if method != Method::GET && method != Method::HEAD {
        builder = builder.header(header::ORIGIN, ORIGIN);
    }
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let response = app
        .clone()
        .oneshot(
            builder
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn aws_check(
    rule: RuleIdentity,
    target_id: &str,
    outcome: Outcome,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    CheckResult::new(
        Collection {
            rule,
            target: Target {
                id: target_id.to_owned(),
                name: format!("AWS {target_id}"),
            },
            run: CollectionRun {
                requested_scope: vec![target_id.to_owned()],
                window_from: None,
                as_of: finished_at,
                collector_version: "aws-test-collector@1",
                started_at,
                finished_at,
            },
            coverage,
        },
        outcome,
        vec![Observation {
            key: "reading".to_owned(),
            label: "AWS check reading".to_owned(),
            detail: format!("Observed {outcome:?} at {}", finished_at.timestamp()),
            source: "AWS fixture".to_owned(),
            observed_at: finished_at,
        }],
        format!("{} on {target_id}.", rule.title),
    )
}

fn google_check(
    tenant: &str,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    enforced: &[bool],
    error: Option<SourceError>,
) -> CheckResult {
    let accounts: Vec<String> = (1..=enforced.len()).map(|n| format!("{n}")).collect();
    let scope = Scope::new(tenant.into(), accounts.clone()).unwrap();
    let observations: Vec<AccountObservation> = accounts
        .iter()
        .zip(enforced)
        .filter(|(_, enforced)| error.is_none() || **enforced)
        .map(|(id, enforced)| AccountObservation {
            user_id: id.clone(),
            customer_id: tenant.into(),
            super_admin: true,
            suspended: false,
            archived: false,
            enrolled: true,
            enforced: *enforced,
            primary_email: None,
            name: None,
        })
        .collect();
    google::result(&scope, started_at, finished_at, &observations, error)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn connector_health_transitions_emit_once_and_roll_back_atomically() {
    // The notice of every connector opens a screen the web app has.
    let web = Path::new(env!("CARGO_MANIFEST_DIR")).join("../web");
    let paths = std::fs::read_to_string(web.join("src/routes/paths.ts")).unwrap();
    let contract: Value =
        serde_json::from_slice(&std::fs::read(web.join("openapi.json")).unwrap()).unwrap();
    let providers: Vec<Provider> = serde_json::from_value(
        contract["components"]["schemas"]["ConnectorProvider"]["enum"].clone(),
    )
    .unwrap();
    assert!(!providers.is_empty());
    for provider in providers {
        let path = health::provider_connection_path(provider);
        assert!(
            paths.contains(&format!(": \"{path}\",")),
            "{path} is no screen"
        );
    }

    let pool = connect().await;
    let workspace = new_workspace(&pool).await;

    // Verified -> no alert.
    let mut tx = pool.begin().await.unwrap();
    health::record_change(
        &mut tx,
        &workspace,
        Provider::Okta,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(outbox_rows(&pool, &workspace).await.is_empty());

    // Non-GitHub connector Verified -> Revoked emits exactly 1 connector_attention event.
    let mut tx = pool.begin().await.unwrap();
    health::record_change(
        &mut tx,
        &workspace,
        Provider::Okta,
        HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 1);
    let first = &rows[0];
    assert_eq!(
        first.event_kind,
        NotificationEventKind::ConnectorAttention.as_str()
    );
    assert_eq!(
        first.category,
        NotificationCategory::ConnectorHealth.as_str()
    );
    assert_eq!(first.batch_key, None);
    assert_eq!(first.actor_member_id, None);
    assert_eq!(first.target_kind, "connector");
    assert_eq!(first.target_id, "okta");
    assert_eq!(first.target_title, "Okta");
    assert_eq!(first.link_path, "/okta");
    assert_eq!(first.recipient_scope.0, RecipientScope::Workspace);
    assert_eq!(first.payload.0["provider"], "okta");
    assert_eq!(first.payload.0["state"], "revoked");
    assert_eq!(first.payload.0["previousState"], "verified");
    assert_eq!(first.payload.0["reason"], "missing_permission");

    // Staying Revoked (same reason OR different reason) records 0 new events.
    for reason in [
        Some(CoverageReason::MissingPermission),
        Some(CoverageReason::SourceUnavailable),
    ] {
        let mut tx = pool.begin().await.unwrap();
        health::record_change(
            &mut tx,
            &workspace,
            Provider::Okta,
            HealthChange {
                state: HealthState::Revoked,
                reason,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        1,
        "staying revoked must emit no additional notification event"
    );

    // Direct transition Revoked -> Degraded emits 1 new event with previousState = revoked.
    let mut tx = pool.begin().await.unwrap();
    health::record_change(
        &mut tx,
        &workspace,
        Provider::Okta,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].payload.0["state"], "degraded");
    assert_eq!(rows[1].payload.0["previousState"], "revoked");
    assert_eq!(rows[1].payload.0["reason"], "rate_limit");
    assert_ne!(rows[0].dedupe_key, rows[1].dedupe_key);

    // Recovering to Verified emits 0; then moving Verified -> Degraded emits 1 new event.
    let mut tx = pool.begin().await.unwrap();
    health::record_change(
        &mut tx,
        &workspace,
        Provider::Okta,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .unwrap();
    health::record_change(
        &mut tx,
        &workspace,
        Provider::Okta,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2].payload.0["state"], "degraded");
    assert_eq!(rows[2].payload.0["previousState"], "verified");
    assert_eq!(rows[2].payload.0["reason"], "rate_limit");
    assert_ne!(rows[1].dedupe_key, rows[2].dedupe_key);

    // Explicit NotConfigured -> Degraded transition emits 1 event with previousState = not_configured.
    let mut tx = pool.begin().await.unwrap();
    health::record_change(
        &mut tx,
        &workspace,
        Provider::Cloudflare,
        HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        },
    )
    .await
    .unwrap();
    health::record_change(
        &mut tx,
        &workspace,
        Provider::Cloudflare,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let all_rows = outbox_rows(&pool, &workspace).await;
    let cf_rows: Vec<&OutboxRow> = all_rows
        .iter()
        .filter(|row| row.target_id == "cloudflare")
        .collect();
    assert_eq!(cf_rows.len(), 1);
    assert_eq!(cf_rows[0].payload.0["state"], "degraded");
    assert_eq!(cf_rows[0].payload.0["previousState"], "not_configured");
    assert_eq!(cf_rows[0].link_path, "/cloudflare");

    // Connectors using health::record (such as Slack) emit once on transition and 0 when
    // staying in degraded or revoked.
    let mut tx = pool.begin().await.unwrap();
    health::record(
        &mut tx,
        &workspace,
        Provider::Slack,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .unwrap();
    health::record(
        &mut tx,
        &workspace,
        Provider::Slack,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        },
    )
    .await
    .unwrap();
    health::record(
        &mut tx,
        &workspace,
        Provider::Slack,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        },
    )
    .await
    .unwrap();
    health::record(
        &mut tx,
        &workspace,
        Provider::Slack,
        HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
    )
    .await
    .unwrap();
    health::record(
        &mut tx,
        &workspace,
        Provider::Slack,
        HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let all_rows = outbox_rows(&pool, &workspace).await;
    let slack_rows: Vec<&OutboxRow> = all_rows
        .iter()
        .filter(|row| row.target_id == "slack")
        .collect();
    assert_eq!(
        slack_rows.len(),
        2,
        "Slack verified -> degraded and degraded -> revoked emit 1 each; staying degraded or revoked emits 0"
    );
    assert_eq!(slack_rows[0].target_title, "Slack");
    assert_eq!(slack_rows[0].link_path, "/slack");
    assert_eq!(slack_rows[0].payload.0["state"], "degraded");
    assert_eq!(slack_rows[1].payload.0["state"], "revoked");
    assert_eq!(slack_rows[1].payload.0["previousState"], "degraded");

    // Demo workspace cannot record connector health or emit connector_attention events.
    let mut demo_tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(DEMO_WORKSPACE)
        .execute(&mut *demo_tx)
        .await
        .unwrap();
    assert!(
        health::record_change(
            &mut demo_tx,
            DEMO_WORKSPACE,
            Provider::Okta,
            HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            },
        )
        .await
        .is_err(),
        "demo workspace must refuse connector health writes"
    );
    assert!(
        health::record(
            &mut demo_tx,
            DEMO_WORKSPACE,
            Provider::Slack,
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::RateLimit),
            },
        )
        .await
        .is_err(),
        "demo workspace must refuse connector health writes"
    );
    let demo_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_events WHERE workspace_id = $1")
            .bind(DEMO_WORKSPACE)
            .fetch_one(&mut *demo_tx)
            .await
            .unwrap();
    assert_eq!(demo_events, 0, "demo workspace must emit 0 health events");
    demo_tx.rollback().await.unwrap();

    // Transactional atomicity: rolling back the health write rolls back the outbox event too.
    let mut tx = pool.begin().await.unwrap();
    health::record_change(
        &mut tx,
        &workspace,
        Provider::Aws,
        HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
    )
    .await
    .unwrap();
    let in_tx_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events
         WHERE workspace_id = $1 AND target_id = 'aws'",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        in_tx_count, 1,
        "outbox event must be written inside the same transaction as the health change"
    );
    tx.rollback().await.unwrap();

    let after_rollback: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events
         WHERE workspace_id = $1 AND target_id = 'aws'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_rollback, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn concurrent_health_writers_emit_single_connector_attention_event() {
    let pool = connect().await;
    let workspace = new_workspace(&pool).await;

    // Seed Verified state for both Okta (record_change) and Slack (record).
    let mut tx = pool.begin().await.unwrap();
    health::record_change(
        &mut tx,
        &workspace,
        Provider::Okta,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .unwrap();
    health::record(
        &mut tx,
        &workspace,
        Provider::Slack,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 1. Concurrent health::record_change on Okta: Verified -> Revoked.
    let mut tx1 = pool.begin().await.unwrap();
    health::record_change(
        &mut tx1,
        &workspace,
        Provider::Okta,
        HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
    )
    .await
    .unwrap();

    let pool2 = pool.clone();
    let ws2 = workspace.clone();
    let task2 = tokio::spawn(async move {
        let mut tx2 = pool2.begin().await.unwrap();
        health::record_change(
            &mut tx2,
            &ws2,
            Provider::Okta,
            HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            },
        )
        .await
        .unwrap();
        tx2.commit().await.unwrap();
    });

    // Second writer must block on the per-(workspace, provider) advisory lock until tx1 commits.
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert!(
        !task2.is_finished(),
        "concurrent health::record_change must serialize behind tx1's advisory lock"
    );
    tx1.commit().await.unwrap();
    task2.await.unwrap();

    let okta_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'connector_attention' AND target_id = 'okta'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        okta_events, 1,
        "two simultaneous verified -> revoked transitions via record_change must emit exactly 1 event"
    );
    let okta_revoked_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'okta' AND state = 'revoked'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        okta_revoked_rows, 1,
        "serialized record_change must also avoid duplicate revoked health rows"
    );

    // 2. Concurrent health::record on Slack: Verified -> Revoked.
    let mut tx1 = pool.begin().await.unwrap();
    health::record(
        &mut tx1,
        &workspace,
        Provider::Slack,
        HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
    )
    .await
    .unwrap();

    let pool2 = pool.clone();
    let ws2 = workspace.clone();
    let task2 = tokio::spawn(async move {
        let mut tx2 = pool2.begin().await.unwrap();
        health::record(
            &mut tx2,
            &ws2,
            Provider::Slack,
            HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            },
        )
        .await
        .unwrap();
        tx2.commit().await.unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert!(
        !task2.is_finished(),
        "concurrent health::record must serialize behind tx1's advisory lock"
    );
    tx1.commit().await.unwrap();
    task2.await.unwrap();

    let slack_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'connector_attention' AND target_id = 'slack'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        slack_events, 1,
        "two simultaneous verified -> revoked transitions via health::record must emit exactly 1 event"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cross_workspace_isolation_for_health_checks_exceptions_and_remediation() {
    let pool = connect().await;
    let ws_a = new_workspace(&pool).await;
    let ws_b = new_workspace(&pool).await;
    let app = test_app(&pool);

    // 1. Health isolation: ws_a moving Okta -> Revoked must not suppress ws_b moving Okta -> Revoked.
    let mut tx = pool.begin().await.unwrap();
    health::record_change(
        &mut tx,
        &ws_a,
        Provider::Okta,
        HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
    )
    .await
    .unwrap();
    health::record_change(
        &mut tx,
        &ws_b,
        Provider::Okta,
        HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let rows_a = outbox_rows(&pool, &ws_a).await;
    let rows_b = outbox_rows(&pool, &ws_b).await;
    assert_eq!(rows_a.len(), 1);
    assert_eq!(rows_b.len(), 1);
    assert_eq!(rows_b[0].target_id, "okta");
    assert!(
        rows_b[0].payload.0.get("previousState").is_none(),
        "ws_a's health history must not leak into ws_b's previousState"
    );

    // 2. Check transition isolation: ws_a failing RULE_A on target "111122223333" must not
    //    suppress ws_b failing RULE_A on the same target ID.
    let now = Utc::now();
    let fail_a = aws_check(
        RULE_A,
        "111122223333",
        Outcome::Failed,
        Coverage::complete(),
        now - Duration::hours(2),
        now - Duration::hours(2),
    );
    let fail_b = aws_check(
        RULE_A,
        "111122223333",
        Outcome::Failed,
        Coverage::complete(),
        now - Duration::hours(1),
        now - Duration::hours(1),
    );
    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &ws_a, &fail_a).await.unwrap();
    let check_b_id = store::record(&mut tx, &ws_b, &fail_b).await.unwrap();
    tx.commit().await.unwrap();

    let rows_b = outbox_rows(&pool, &ws_b).await;
    assert_eq!(rows_b.len(), 2);
    assert_eq!(rows_b[1].target_id, check_b_id);
    assert!(
        rows_b[1].payload.0.get("previousStatus").is_none(),
        "ws_a's prior failed check must not suppress or leak into ws_b"
    );

    // 3. Exception and remediation task isolation: active approved exception and open
    //    remediation task in ws_a must not suppress the identical rule/target or check_id in ws_b.
    let operator_a = login(&pool, &app, &ws_a, "operator", Role::Operator).await;
    let approver_a = login(&pool, &app, &ws_a, "approver", Role::Operator).await;
    login(&pool, &app, &ws_a, "owner", Role::Operator).await;

    let first_except_a = google_check(
        "C03cross",
        now - Duration::hours(10),
        now - Duration::hours(10),
        &[true, false],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    let exc_id_a = store::record(&mut tx, &ws_a, &first_except_a)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let (status, review) = call_session(
        &app,
        Method::GET,
        &format!("/api/checks/{exc_id_a}/review"),
        &operator_a,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, proposed) = call_session(
        &app,
        Method::POST,
        &format!("/api/checks/{exc_id_a}/exceptions"),
        &operator_a,
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "operator",
            "requestId": "cross-ws-prop",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "owner",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Exception only in workspace A.",
            "expiresAt": (now + Duration::days(30)).to_rfc3339(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let exception_id = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let (status, decided) = call_session(
        &app,
        Method::POST,
        &format!("/api/checks/{exc_id_a}/exceptions/{exception_id}/decision"),
        &approver_a,
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "approver",
            "requestId": "cross-ws-dec",
            "evidenceRevisionDigest": digest,
            "decision": "approved",
            "reason": "Approved for workspace A only.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");

    let first_remed_a = google_check(
        "C04cross",
        now - Duration::hours(10),
        now - Duration::hours(10),
        &[true, false],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    let remed_id_a = store::record(&mut tx, &ws_a, &first_remed_a).await.unwrap();
    tx.commit().await.unwrap();
    let (status, task) = call_session(
        &app,
        Method::POST,
        "/api/remediations",
        &operator_a,
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "operator",
            "requestId": "cross-ws-remed",
            "sourceKind": "connector_check",
            "sourceId": remed_id_a,
            "ownerMemberId": "owner",
            "severity": "high",
            "dueOn": (now + Duration::days(14)).date_naive().to_string(),
            "dueReason": "Remediation only in workspace A.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");

    // Same check_id in ws_b with ws_a holding both a direct exception and an open task.
    let shared_check_id = "cross-ws-shared-id";
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $3, 'Shared check', 'Synthetic', 'acme/repo', statement_timestamp(), 'failed', 'Rule'),
                ($2, $3, 'Shared check', 'Synthetic', 'acme/repo', statement_timestamp(), 'failed', 'Rule')",
    )
    .bind(&ws_a)
    .bind(&ws_b)
    .bind(shared_check_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts
             (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, $2, 'sha256:2222222222222222222222222222222222222222222222222222222222222222', '{}'::jsonb)",
    )
    .bind(&ws_a)
    .bind(shared_check_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let shared_exc_a: i64 = sqlx::query_scalar(
        "INSERT INTO check_exception_proposals
             (workspace_id, check_id, evidence_revision_digest, owner_member_id,
              proposed_by_member_id, request_id, reason, expires_at)
         VALUES ($1, $2, 'sha256:2222222222222222222222222222222222222222222222222222222222222222',
                 'owner', 'operator', 'req-cross-direct', 'Workspace A only',
                 statement_timestamp() + interval '30 days')
         RETURNING id",
    )
    .bind(&ws_a)
    .bind(shared_check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_decisions
             (workspace_id, check_id, exception_id, decision, reason,
              decided_by_member_id, request_id, decided_as)
         VALUES ($1, $2, $3, 'approved', 'Approved', 'approver', 'req-cross-direct-dec', 'operator')",
    )
    .bind(&ws_a)
    .bind(shared_check_id)
    .bind(shared_exc_a)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, failure_check_id, owner_member_id,
              opened_by, assigned_by, severity, default_due_on, due_on)
         VALUES ($1, 'review_disposition', $2, NULL, 'owner', 'operator', 'operator', 'high',
                 (statement_timestamp() AT TIME ZONE 'UTC')::date + 7,
                 (statement_timestamp() AT TIME ZONE 'UTC')::date + 7)",
    )
    .bind(&ws_a)
    .bind(shared_check_id)
    .execute(&mut *tx)
    .await
    .unwrap();

    // Workspace B records failures on the identical Google targets and shared_check_id: all 3 MUST emit.
    let fail_exc_b = google_check(
        "C03cross",
        now - Duration::hours(1),
        now - Duration::hours(1),
        &[true, false],
        None,
    );
    let fail_remed_b = google_check(
        "C04cross",
        now - Duration::hours(1),
        now - Duration::hours(1),
        &[true, false],
        None,
    );
    let id_exc_b = store::record(&mut tx, &ws_b, &fail_exc_b).await.unwrap();
    let id_remed_b = store::record(&mut tx, &ws_b, &fail_remed_b).await.unwrap();
    let shared_b_emitted = emit_check_failed_if_eligible(
        &mut tx,
        &ws_b,
        shared_check_id,
        "Shared check",
        Outcome::Failed,
        "check_failed:cross:b",
        CheckAlertSubject::Standalone {
            provider: Some(Provider::Github),
            target_name: "acme/repo",
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert!(shared_b_emitted);
    let rows_b = outbox_rows(&pool, &ws_b).await;
    let ids_b: Vec<&str> = rows_b.iter().map(|r| r.target_id.as_str()).collect();
    assert!(ids_b.contains(&id_exc_b.as_str()));
    assert!(ids_b.contains(&id_remed_b.as_str()));
    assert!(ids_b.contains(&shared_check_id));
}

struct AzureMultiSubFetch {
    tenant: &'static str,
    subs: [(&'static str, &'static str); 2],
}

impl azure::source::Fetch for AzureMultiSubFetch {
    async fn get(&self, url: String) -> Result<Value, azure::source::SourceError> {
        for (sub, name) in self.subs {
            let sub_url = format!(
                "{}/subscriptions/{sub}?api-version={}",
                azure::source::RESOURCE_MANAGER,
                azure::collect::SUBSCRIPTIONS_API
            );
            if url == sub_url {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                return Ok(json!({
                    "subscriptionId": sub,
                    "displayName": name,
                    "tenantId": self.tenant,
                    "state": "Enabled"
                }));
            }
        }
        Err(azure::source::SourceError::PermissionDenied)
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_multi_subscription_run_shares_one_batch_key() {
    let pool = connect().await;
    let ws_azure = new_workspace(&pool).await;
    let sub_1 = "11111111-1111-4111-8111-111111111111";
    let sub_2 = "22222222-2222-4222-8222-222222222222";
    let tenant = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
    let azure_fetch = AzureMultiSubFetch {
        tenant,
        subs: [(sub_1, "Sub One"), (sub_2, "Sub Two")],
    };
    let azure_config = azure::Config {
        workspace: ws_azure.clone(),
        tenant_id: tenant.to_owned(),
        subscriptions: vec![sub_1.to_owned(), sub_2.to_owned()],
        credentials: azure::Credentials::AzureCli,
        parameters: azure::Parameters::default(),
    };
    let azure_results = azure::run::collect(&azure_fetch, &azure_config, None)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    for result in &azure_results {
        store::record(&mut tx, &ws_azure, result).await.unwrap();
    }
    tx.commit().await.unwrap();

    let azure_rows = outbox_rows(&pool, &ws_azure).await;
    let azure_targets: BTreeSet<&str> = azure_rows
        .iter()
        .filter_map(|row| row.payload.0["targetName"].as_str())
        .collect();
    assert!(
        azure_targets.contains("Sub One") && azure_targets.contains("Sub Two"),
        "expected alerts for both Azure subscriptions, got {azure_targets:?}"
    );
    let azure_batches: BTreeSet<&str> = azure_rows
        .iter()
        .map(|row| row.batch_key.as_deref().unwrap())
        .map(|key| key.trim_end_matches(":insufficient_evidence"))
        .collect();
    assert_eq!(
        azure_batches.len(),
        1,
        "all Azure checks from one multi-subscription run must share one batch_key: {azure_batches:?}"
    );
}
