//! Integration tests for connector health degradation/revocation alerts (`connector_attention`)
//! and batched failed/insufficient-evidence check alerts (`check_failed`) written to the
//! transactional `notification_events` outbox (IAN-853, NOTIF-5).

use std::{
    collections::BTreeSet,
    num::NonZeroU64,
    path::Path,
    sync::{Arc, Mutex},
};

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::{Path as UrlPath, State as Fixture},
    http::{Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Duration, SecondsFormat, TimeDelta, Utc};
use futures_util::future::BoxFuture;
use open_compliance_core::notification_events::{
    EVENT_DEDUPE_KEY_MAX, NotificationCategory, NotificationEventKind, RecipientScope,
};
use open_compliance_google_workspace::{AccountObservation, Scope, SourceError};
use serde_json::{Value, json};
use sqlx::{PgPool, types::Json as DbJson};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState,
    access::{self, AccessPolicy, DEMO_WORKSPACE, OidcSessionPolicy, Role},
    azure,
    capabilities::Preset,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target, google,
        health::{self, HealthChange, HealthState},
        imported::{
            ImportedCheckResult, ImportedCollection, ImportedCollectionRun, ImportedRuleIdentity,
            record_in_tx,
        },
        store::{self, CheckAlertSubject, check_failed_dedupe_key, emit_check_failed_if_eligible},
    },
    email_domain::resolver::{Answer, DnsResolver, Dnssec, Read as DnsRead},
    github_approval::{ApprovalSnapshot, CommitSha, Review, ReviewState},
    github_routes::Connection as GithubConnection,
    github_schedule,
    github_schedule_store::{self as github_schedules, Scope as GithubScheduleScope},
    github_store,
    github_transport::{
        AppCredentials, Capture, GitHubTransport, Repository, WindowCaptures,
        fake_listing::{self, ListingRequest},
    },
    github_window_store, google_cloud,
};

const TEST_DB_ENV: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";

const HEAD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

const RULE_B: RuleIdentity = RuleIdentity {
    id: "aws.cloudtrail-enabled",
    version: "aws.cloudtrail-enabled@1",
    provider: Provider::Aws,
    permissions: &["cloudtrail:DescribeTrails"],
    check_prefix: "aws-cloudtrail",
    record_addressed: true,
    title: "CloudTrail logging active",
    statement: "At least one multi-region CloudTrail trail must be logging.",
};

const RULE_C: RuleIdentity = RuleIdentity {
    id: "aws.iam-root-mfa",
    version: "aws.iam-root-mfa@1",
    provider: Provider::Aws,
    permissions: &["iam:GetAccountSummary"],
    check_prefix: "aws-root-mfa",
    record_addressed: true,
    title: "AWS root account MFA enabled",
    statement: "The AWS account root user must have MFA enabled.",
};

const RULE_D: RuleIdentity = RuleIdentity {
    id: "aws.rds-backups",
    version: "aws.rds-backups@1",
    provider: Provider::Aws,
    permissions: &["rds:DescribeDBInstances"],
    check_prefix: "aws-rds-backups",
    record_addressed: true,
    title: "RDS automated backups enabled",
    statement: "Every RDS database instance must have automated backups enabled.",
};

const RULE_E: RuleIdentity = RuleIdentity {
    id: "aws.kms-rotation",
    version: "aws.kms-rotation@1",
    provider: Provider::Aws,
    permissions: &["kms:GetKeyRotationStatus"],
    check_prefix: "aws-kms-rotation",
    record_addressed: true,
    title: "KMS key rotation enabled",
    statement: "Customer-managed KMS keys must rotate annually.",
};

const RULE_F: RuleIdentity = RuleIdentity {
    id: "aws.ebs-encryption",
    version: "aws.ebs-encryption@1",
    provider: Provider::Aws,
    permissions: &["ec2:GetEbsEncryptionByDefault"],
    check_prefix: "aws-ebs-encryption",
    record_addressed: true,
    title: "EBS default encryption enabled",
    statement: "EBS encryption by default must be enabled in every region.",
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

async fn push_custom_result(
    app: &Router,
    token: &str,
    rule_id: &str,
    idempotency_key: &str,
    body: &Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/custom-rules/{rule_id}/results"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("Idempotency-Key", idempotency_key)
                .body(Body::from(body.to_string()))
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

fn github_capture(repo_id: u64, passed: bool, seconds_offset: i64) -> Capture {
    let base = DateTime::from_timestamp(1_765_000_000 + seconds_offset, 0).unwrap();
    let head = Some(CommitSha::try_from(HEAD_SHA.to_owned()).unwrap());
    let reviews = if passed {
        vec![Review {
            id: Some(NonZeroU64::new(10).unwrap()),
            reviewer_id: Some(NonZeroU64::new(20).unwrap()),
            reviewer_login: Some("reviewer".to_owned()),
            state: Some(ReviewState::Approved),
            commit_sha: head.clone(),
            submitted_at: Some(base),
        }]
    } else {
        Vec::new()
    };
    Capture {
        repository_id: Some(NonZeroU64::new(repo_id).unwrap()),
        snapshot: ApprovalSnapshot {
            author_id: Some(NonZeroU64::new(1).unwrap()),
            merged_at: Some(base + Duration::seconds(30)),
            head_sha: head,
            reviews: Some(reviews),
            dismissals: Some(Vec::new()),
            reviews_complete: true,
            dismissal_history_complete: true,
        },
        review_failure: None,
        dismissal_failure: None,
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn connector_health_transitions_emit_once_and_roll_back_atomically() {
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
async fn connector_store_batches_newly_failed_checks_per_run_and_skips_passing_and_unchanged() {
    let pool = connect().await;
    let workspace = new_workspace(&pool).await;

    let run1_start = Utc::now() - Duration::hours(3);
    let run1_end = run1_start + Duration::seconds(15);

    let failed_a = aws_check(
        RULE_A,
        "111122223333",
        Outcome::Failed,
        Coverage::complete(),
        run1_start,
        run1_end,
    );
    let failed_b = aws_check(
        RULE_B,
        "111122223333",
        Outcome::Failed,
        Coverage::complete(),
        run1_start,
        run1_end,
    );
    let failed_c = aws_check(
        RULE_C,
        "111122223333",
        Outcome::Failed,
        Coverage::complete(),
        run1_start,
        run1_end,
    );
    let insufficient_d = aws_check(
        RULE_D,
        "111122223333",
        Outcome::Passed,
        Coverage::interrupted(false, CoverageReason::MissingPermission),
        run1_start,
        run1_end,
    );
    let passed_e = aws_check(
        RULE_E,
        "111122223333",
        Outcome::Passed,
        Coverage::complete(),
        run1_start,
        run1_end,
    );
    let na_f = aws_check(
        RULE_F,
        "111122223333",
        Outcome::NotApplicable,
        Coverage::complete(),
        run1_start,
        run1_end,
    );

    let mut tx = pool.begin().await.unwrap();
    let id_a = store::record(&mut tx, &workspace, &failed_a).await.unwrap();
    let id_b = store::record(&mut tx, &workspace, &failed_b).await.unwrap();
    let id_c = store::record(&mut tx, &workspace, &failed_c).await.unwrap();
    let id_d = store::record(&mut tx, &workspace, &insufficient_d)
        .await
        .unwrap();
    let id_e = store::record(&mut tx, &workspace, &passed_e).await.unwrap();
    let id_f = store::record(&mut tx, &workspace, &na_f).await.unwrap();
    tx.commit().await.unwrap();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(
        rows.len(),
        4,
        "3 newly failed + 1 insufficient_evidence must emit 4 events; passed and N/A must emit 0"
    );
    let batch_1 = rows[0]
        .batch_key
        .as_deref()
        .expect("check_failed events from a collection run must carry a batch_key");
    for row in &rows {
        assert_eq!(row.event_kind, NotificationEventKind::CheckFailed.as_str());
        assert_eq!(row.category, NotificationCategory::FailedChecks.as_str());
        assert_eq!(row.batch_key.as_deref(), Some(batch_1));
        assert_eq!(row.target_kind, "check");
        assert_eq!(row.link_path, format!("/evidence?check={}", row.target_id));
        assert_eq!(row.recipient_scope.0, RecipientScope::Workspace);
        assert_eq!(row.payload.0["provider"], "aws");
    }
    let emitted_ids: Vec<&str> = rows.iter().map(|row| row.target_id.as_str()).collect();
    assert!(emitted_ids.contains(&id_a.as_str()));
    assert!(emitted_ids.contains(&id_b.as_str()));
    assert!(emitted_ids.contains(&id_c.as_str()));
    assert!(emitted_ids.contains(&id_d.as_str()));
    assert!(!emitted_ids.contains(&id_e.as_str()));
    assert!(!emitted_ids.contains(&id_f.as_str()));

    // Replay of identical run emits 0.
    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &workspace, &failed_a).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 4);

    // Run 2: RULE_A stays failed (0), RULE_D stays insufficient_evidence (0), RULE_E moves
    // passed -> failed (1 new event with a new batch_key).
    let run2_start = Utc::now() - Duration::hours(2);
    let run2_end = run2_start + Duration::seconds(15);
    let still_failed_a = aws_check(
        RULE_A,
        "111122223333",
        Outcome::Failed,
        Coverage::complete(),
        run2_start,
        run2_end,
    );
    let still_insufficient_d = aws_check(
        RULE_D,
        "111122223333",
        Outcome::Passed,
        Coverage::interrupted(false, CoverageReason::MissingPermission),
        run2_start,
        run2_end,
    );
    let newly_failed_e = aws_check(
        RULE_E,
        "111122223333",
        Outcome::Failed,
        Coverage::complete(),
        run2_start,
        run2_end,
    );

    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &workspace, &still_failed_a)
        .await
        .unwrap();
    store::record(&mut tx, &workspace, &still_insufficient_d)
        .await
        .unwrap();
    let id_e2 = store::record(&mut tx, &workspace, &newly_failed_e)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 5);
    let row_e2 = &rows[4];
    assert_eq!(row_e2.target_id, id_e2);
    assert_eq!(row_e2.payload.0["status"], "failed");
    assert_eq!(row_e2.payload.0["previousStatus"], "passed");
    assert_ne!(
        row_e2.batch_key.as_deref(),
        Some(batch_1),
        "a separate collection run must use its own batch_key"
    );

    // Transactional rollback proof: failed check + outbox row roll back together.
    let run3_start = Utc::now() - Duration::hours(1);
    let run3_end = run3_start + Duration::seconds(15);
    let rolled_back = aws_check(
        RULE_F,
        "111122223333",
        Outcome::Failed,
        Coverage::complete(),
        run3_start,
        run3_end,
    );
    let mut tx = pool.begin().await.unwrap();
    let rolled_id = store::record(&mut tx, &workspace, &rolled_back)
        .await
        .unwrap();
    let visible_in_tx: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events WHERE workspace_id = $1 AND target_id = $2",
    )
    .bind(&workspace)
    .bind(&rolled_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(visible_in_tx, 1);
    tx.rollback().await.unwrap();

    let after_rollback: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events WHERE workspace_id = $1 AND target_id = $2",
    )
    .bind(&workspace)
    .bind(&rolled_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_rollback, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn active_exception_and_open_remediation_suppress_check_failed_events() {
    let pool = connect().await;
    let workspace = new_workspace(&pool).await;
    let app = test_app(&pool);

    let operator = login(&pool, &app, &workspace, "operator", Role::Operator).await;
    let approver = login(&pool, &app, &workspace, "approver", Role::Operator).await;
    login(&pool, &app, &workspace, "owner", Role::Operator).await;

    let now = Utc::now();

    // 1. Active exception: tenant C03except fails -> exception approved -> partial run
    //    (insufficient_evidence, does not fix the exception) -> next failure transitions
    //    insufficient_evidence -> failed, yet MUST emit 0 because the active exception covers it.
    let first_except = google_check(
        "C03except",
        now - Duration::hours(10),
        now - Duration::hours(10),
        &[true, false],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    let excepted_id = store::record(&mut tx, &workspace, &first_except)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 1);

    let (status, review) = call_session(
        &app,
        Method::GET,
        &format!("/api/checks/{excepted_id}/review"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let expires = (now + Duration::days(30)).to_rfc3339();
    let (status, proposed) = call_session(
        &app,
        Method::POST,
        &format!("/api/checks/{excepted_id}/exceptions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "propose-except",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "owner",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Hardware keys roll out next month.",
            "expiresAt": expires,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let exception_id = proposed["exception"]["id"].as_str().unwrap().to_owned();

    let (status, decided) = call_session(
        &app,
        Method::POST,
        &format!("/api/checks/{excepted_id}/exceptions/{exception_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "decide-except",
            "evidenceRevisionDigest": digest,
            "decision": "approved",
            "reason": "Compensating review approved.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    sqlx::query(
        "UPDATE check_exception_decisions
         SET decided_at = statement_timestamp() - interval '9 hours'
         WHERE workspace_id = $1 AND exception_id = $2",
    )
    .bind(&workspace)
    .bind(exception_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    // Intermediate partial-coverage run moves status to insufficient_evidence without fixing
    // the exception, so the next failure genuinely transitions insufficient_evidence -> failed.
    let partial_except = google_check(
        "C03except",
        now - Duration::hours(8),
        now - Duration::hours(8),
        &[true, true],
        Some(SourceError::RateLimited),
    );
    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &workspace, &partial_except)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let count_before_covered_fail = outbox_rows(&pool, &workspace).await.len();

    let covered_fail = google_check(
        "C03except",
        now - Duration::hours(7),
        now - Duration::hours(7),
        &[true, false],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    let covered_fail_id = store::record(&mut tx, &workspace, &covered_fail)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before_covered_fail,
        "a failing check covered by an active approved exception must emit 0 events"
    );
    assert!(
        !outbox_rows(&pool, &workspace)
            .await
            .iter()
            .any(|row| row.target_id == covered_fail_id)
    );

    // 1b. Exception expiry semantics:
    //     - Expiring an approved exception with no new failed run writes 0 check_failed events
    //       (expiry itself is surfaced by My work `WorkKind::ExpiredException` and work_digest).
    //     - A continuously failing check (failed -> failed) after expiry writes 0 check_failed
    //       events because the check did not transition status.
    //     - A real post-expiry transition into failed (insufficient_evidence -> failed) is no
    //       longer suppressed and writes 1 check_failed event.
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '10 hours',
             expires_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(exception_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before_covered_fail,
        "expiring an exception with no new run must emit 0 check_failed events"
    );

    let continuous_fail_after_expiry = google_check(
        "C03except",
        now - Duration::hours(6),
        now - Duration::hours(6),
        &[true, false],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &workspace, &continuous_fail_after_expiry)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before_covered_fail,
        "continuously failed check (failed -> failed) after exception expiry must emit 0 check_failed events"
    );

    let post_expiry_partial = google_check(
        "C03except",
        now - Duration::hours(5),
        now - Duration::hours(5),
        &[true, true],
        Some(SourceError::RateLimited),
    );
    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &workspace, &post_expiry_partial)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let count_before_post_expiry_fail = outbox_rows(&pool, &workspace).await.len();

    let post_expiry_fail = google_check(
        "C03except",
        now - Duration::hours(4),
        now - Duration::hours(4),
        &[true, false],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    let post_expiry_fail_id = store::record(&mut tx, &workspace, &post_expiry_fail)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let rows_after_expiry = outbox_rows(&pool, &workspace).await;
    assert_eq!(
        rows_after_expiry.len(),
        count_before_post_expiry_fail + 1,
        "a failing transition after exception expiry must emit 1 check_failed event"
    );
    assert_eq!(
        rows_after_expiry.last().unwrap().target_id,
        post_expiry_fail_id
    );

    // Direct approved exception expiry (check_exception_proposals + check_exception_decisions):
    // suppressed while expires_at > statement_timestamp(), emits once expired.
    let direct_check_id = "direct-expiry-check";
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'Direct exception check', 'Synthetic', 'acme/repo', statement_timestamp(), 'failed', 'Rule')",
    )
    .bind(&workspace)
    .bind(direct_check_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts
             (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, $2, 'sha256:1111111111111111111111111111111111111111111111111111111111111111', '{}'::jsonb)",
    )
    .bind(&workspace)
    .bind(direct_check_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let direct_exc_id: i64 = sqlx::query_scalar(
        "INSERT INTO check_exception_proposals
             (workspace_id, check_id, evidence_revision_digest, owner_member_id,
              proposed_by_member_id, request_id, reason, expires_at)
         VALUES ($1, $2, 'sha256:1111111111111111111111111111111111111111111111111111111111111111',
                 'owner', 'operator', 'req-direct-prop', 'Temporary waiver',
                 statement_timestamp() + interval '10 days')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(direct_check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_decisions
             (workspace_id, check_id, exception_id, decision, reason,
              decided_by_member_id, request_id, decided_as)
         VALUES ($1, $2, $3, 'approved', 'Approved', 'approver', 'req-direct-dec', 'operator')",
    )
    .bind(&workspace)
    .bind(direct_check_id)
    .bind(direct_exc_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let suppressed_while_active = emit_check_failed_if_eligible(
        &mut tx,
        &workspace,
        direct_check_id,
        "Direct exception check",
        Outcome::Failed,
        "check_failed:direct:test",
        CheckAlertSubject::Standalone {
            provider: Some(Provider::Github),
            target_name: "acme/repo",
        },
    )
    .await
    .unwrap();
    assert!(
        !suppressed_while_active,
        "active direct approved exception must suppress check_failed"
    );
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '2 hours',
             expires_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(direct_exc_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let emitted_after_direct_expiry = emit_check_failed_if_eligible(
        &mut tx,
        &workspace,
        direct_check_id,
        "Direct exception check",
        Outcome::Failed,
        "check_failed:direct:test",
        CheckAlertSubject::Standalone {
            provider: Some(Provider::Github),
            target_name: "acme/repo",
        },
    )
    .await
    .unwrap();
    assert!(
        emitted_after_direct_expiry,
        "expired direct approved exception must no longer suppress check_failed"
    );
    tx.commit().await.unwrap();

    // 2. Open remediation task: tenant C04remed fails -> open connector_check task ->
    //    subsequent transitions to insufficient_evidence and back to failed emit 0 while task is
    //    open; once a complete pass closes the task, a later failure emits 1 new event.
    let first_remed = google_check(
        "C04remed",
        now - Duration::hours(10),
        now - Duration::hours(10),
        &[true, false],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    let remed_fail_id = store::record(&mut tx, &workspace, &first_remed)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let count_after_first_remed = outbox_rows(&pool, &workspace).await.len();

    let due_on = (now + Duration::days(14)).date_naive().to_string();
    let (status, task) = call_session(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "assign-remed",
            "sourceKind": "connector_check",
            "sourceId": remed_fail_id,
            "ownerMemberId": "owner",
            "severity": "high",
            "dueOn": due_on,
            "dueReason": "Owner scheduled rollout.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["status"], "open");

    let while_open_insufficient = google_check(
        "C04remed",
        now - Duration::hours(8),
        now - Duration::hours(8),
        &[true, true],
        Some(SourceError::RateLimited),
    );
    let while_open_failed = google_check(
        "C04remed",
        now - Duration::hours(7),
        now - Duration::hours(7),
        &[true, false],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &workspace, &while_open_insufficient)
        .await
        .unwrap();
    store::record(&mut tx, &workspace, &while_open_failed)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_after_first_remed,
        "transitions while an open remediation task follows the subject must emit 0 events"
    );

    // A complete passing run closes the connector task; a later regression must emit again.
    let fixed_pass = google_check(
        "C04remed",
        now - Duration::hours(6),
        now - Duration::hours(6),
        &[true, true],
        None,
    );
    let regressed_fail = google_check(
        "C04remed",
        now - Duration::hours(5),
        now - Duration::hours(5),
        &[true, false],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &workspace, &fixed_pass)
        .await
        .unwrap();
    let regressed_id = store::record(&mut tx, &workspace, &regressed_fail)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), count_after_first_remed + 1);
    assert_eq!(rows.last().unwrap().target_id, regressed_id);
    assert_eq!(rows.last().unwrap().payload.0["previousStatus"], "passed");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn imported_prowler_checks_batch_in_same_tx_and_skip_passing_and_unchanged() {
    let pool = connect().await;
    let workspace = new_workspace(&pool).await;

    let t1 = Utc::now() - Duration::hours(4);
    let t2 = t1 + Duration::seconds(11);
    let t3 = t1 + Duration::seconds(23);
    let t4 = t1 + Duration::seconds(37);

    let make_imported = |rule_id: &str,
                         target_id: &str,
                         outcome: Outcome,
                         coverage: Coverage,
                         at: DateTime<Utc>| {
        ImportedCheckResult::new(
            ImportedCollection {
                rule: ImportedRuleIdentity {
                    id: rule_id.to_owned(),
                    version: format!("{rule_id}@1"),
                    provider: Provider::Aws,
                    permissions: vec!["prowler:json-ocsf".to_owned()],
                    check_prefix: "prowler".to_owned(),
                    title: format!("Prowler {rule_id}"),
                    statement: format!("Prowler check {rule_id}"),
                },
                target: Target {
                    id: target_id.to_owned(),
                    name: target_id.to_owned(),
                },
                run: ImportedCollectionRun {
                    requested_scope: vec!["account:111122223333".to_owned()],
                    window_from: None,
                    as_of: at,
                    collector_version: "prowler/5.53.0".to_owned(),
                    started_at: at,
                    finished_at: at,
                },
                coverage,
            },
            outcome,
            vec![Observation {
                key: "finding".to_owned(),
                label: "Prowler finding".to_owned(),
                detail: format!("Finding at {}", at.timestamp()),
                source: "Prowler 5.53.0".to_owned(),
                observed_at: at,
            }],
            format!("Imported {rule_id}"),
        )
    };

    // Even when findings inside one Prowler scan carry different observed_at timestamps,
    // recording them in one transaction batches all newly failed / insufficient_evidence checks.
    let f1 = make_imported(
        "prowler.s3-public",
        "prowler:111:eu-west-1:s3_public:bucket-a",
        Outcome::Failed,
        Coverage::complete(),
        t1,
    );
    let f2 = make_imported(
        "prowler.s3-public",
        "prowler:111:eu-west-1:s3_public:bucket-b",
        Outcome::Failed,
        Coverage::complete(),
        t2,
    );
    let f3 = make_imported(
        "prowler.iam-mfa",
        "prowler:111:global:iam_mfa:user-a",
        Outcome::Passed,
        Coverage::interrupted(false, CoverageReason::MissingPermission),
        t3,
    );
    let f4 = make_imported(
        "prowler.s3-public",
        "prowler:111:eu-west-1:s3_public:bucket-c",
        Outcome::Passed,
        Coverage::complete(),
        t4,
    );

    let mut tx = pool.begin().await.unwrap();
    let id1 = record_in_tx(&mut tx, &workspace, &f1).await.unwrap();
    let id2 = record_in_tx(&mut tx, &workspace, &f2).await.unwrap();
    let id3 = record_in_tx(&mut tx, &workspace, &f3).await.unwrap();
    let id4 = record_in_tx(&mut tx, &workspace, &f4).await.unwrap();
    tx.commit().await.unwrap();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 3);
    let batch_key = rows[0]
        .batch_key
        .as_deref()
        .expect("imported scan failures must share one batch_key");
    for row in &rows {
        assert_eq!(row.event_kind, NotificationEventKind::CheckFailed.as_str());
        assert_eq!(row.batch_key.as_deref(), Some(batch_key));
    }
    let ids: Vec<&str> = rows.iter().map(|row| row.target_id.as_str()).collect();
    assert!(ids.contains(&id1.as_str()));
    assert!(ids.contains(&id2.as_str()));
    assert!(ids.contains(&id3.as_str()));
    assert!(!ids.contains(&id4.as_str()));

    // A later scan with the same subject still failed emits 0; rolling back emits 0.
    let f1_repeat = make_imported(
        "prowler.s3-public",
        "prowler:111:eu-west-1:s3_public:bucket-a",
        Outcome::Failed,
        Coverage::complete(),
        t4 + Duration::hours(1),
    );
    let mut tx = pool.begin().await.unwrap();
    record_in_tx(&mut tx, &workspace, &f1_repeat).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 3);

    let rolled_back = make_imported(
        "prowler.kms",
        "prowler:111:eu-west-1:kms:key-1",
        Outcome::Failed,
        Coverage::complete(),
        t4 + Duration::hours(2),
    );
    let mut tx = pool.begin().await.unwrap();
    record_in_tx(&mut tx, &workspace, &rolled_back)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 3);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_captures_and_windows_emit_batched_check_failed_and_skip_passing_and_examples() {
    let pool = connect().await;
    let workspace = new_workspace(&pool).await;
    let repo = Repository {
        owner: "acme",
        name: "service",
    };

    // Single passing PR capture -> 0 events; single failing PR capture -> 1 event.
    let mut tx = pool.begin().await.unwrap();
    github_store::store_capture(
        &mut tx,
        None,
        &workspace,
        &repo,
        NonZeroU64::new(1).unwrap(),
        github_capture(77, true, 10),
    )
    .await
    .unwrap();
    let failed_single = github_store::store_capture(
        &mut tx,
        None,
        &workspace,
        &repo,
        NonZeroU64::new(2).unwrap(),
        github_capture(77, false, 20),
    )
    .await
    .unwrap();
    // Synthetic example seed must not emit workspace alerts.
    github_store::store_example(
        &mut tx,
        None,
        &workspace,
        NonZeroU64::new(99).unwrap(),
        github_capture(77, false, 30).snapshot,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].event_kind,
        NotificationEventKind::CheckFailed.as_str()
    );
    assert_eq!(rows[0].target_id, failed_single.check_id);
    assert_eq!(rows[0].payload.0["provider"], "github");
    assert_eq!(rows[0].payload.0["status"], "failed");
    assert!(rows[0].batch_key.is_some());

    // A window with two failing PRs and one passing PR emits two events sharing one batch_key.
    let window_start = DateTime::from_timestamp(1_765_001_000, 0).unwrap();
    let window_end = DateTime::from_timestamp(1_765_002_000, 0).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let outcome = github_window_store::record(
        &mut tx,
        None,
        &workspace,
        NonZeroU64::new(501).unwrap(),
        &repo,
        window_start..window_end,
        WindowCaptures {
            repository_id: NonZeroU64::new(77).unwrap(),
            captures: vec![
                (NonZeroU64::new(10).unwrap(), github_capture(77, false, 100)),
                (NonZeroU64::new(11).unwrap(), github_capture(77, true, 110)),
                (NonZeroU64::new(12).unwrap(), github_capture(77, false, 120)),
            ],
            failure: None,
            fits_before: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 3);
    let win_events = &rows[1..3];
    assert_eq!(win_events[0].batch_key, win_events[1].batch_key);
    assert_ne!(win_events[0].batch_key, rows[0].batch_key);
    let win_ids: Vec<&str> = win_events.iter().map(|r| r.target_id.as_str()).collect();
    assert!(win_ids.contains(&outcome.check_ids[0].as_str()));
    assert!(!win_ids.contains(&outcome.check_ids[1].as_str()));
    assert!(win_ids.contains(&outcome.check_ids[2].as_str()));

    // Rollback of a failing capture rolls back its outbox event atomically.
    let mut tx = pool.begin().await.unwrap();
    let rolled = github_store::store_capture(
        &mut tx,
        None,
        &workspace,
        &repo,
        NonZeroU64::new(13).unwrap(),
        github_capture(77, false, 200),
    )
    .await
    .unwrap();
    let in_tx: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events WHERE workspace_id = $1 AND target_id = $2",
    )
    .bind(&workspace)
    .bind(&rolled.check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(in_tx, 1);
    tx.rollback().await.unwrap();
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 3);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn custom_rules_push_emits_on_transition_and_skips_passing_replays_and_unchanged() {
    let pool = connect().await;
    let workspace = new_workspace(&pool).await;
    let app = test_app(&pool);

    let cookie = login(&pool, &app, &workspace, "operator", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("operator")
    .bind(&[Preset::Administrator, Preset::ComplianceManager][..])
    .execute(&pool)
    .await
    .unwrap();

    let (status, created_rule) = call_session(
        &app,
        Method::POST,
        "/api/custom-rules",
        &cookie,
        Some(json!({
            "requestId": "define-backups",
            "id": "backups.restore-tested",
            "title": "Backup restore tested",
            "description": "Verifies backup restore drill succeeded.",
            "passesWhen": "Restore verified cleanly.",
            "failsWhen": "Restore failed.",
            "cadenceHours": 24,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created_rule}");

    let (status, register) =
        call_session(&app, Method::GET, "/api/api-tokens", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{register}");

    let (status, created_token) = call_session(
        &app,
        Method::POST,
        "/api/api-tokens",
        &cookie,
        Some(json!({
            "requestId": "token-backups",
            "name": "Backup script",
            "scopes": ["push_results"],
            "customRules": ["backups.restore-tested"],
            "expiresOn": register["expiry"]["defaultExpiresOn"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created_token}");
    let token_value = created_token["value"].as_str().unwrap().to_owned();

    let now = Utc::now();
    let ts = |hours_ago: i64| {
        (now - Duration::hours(hours_ago)).to_rfc3339_opts(SecondsFormat::Secs, true)
    };

    // 1. Passing push -> 0 events.
    let (status, _) = push_custom_result(
        &app,
        &token_value,
        "backups.restore-tested",
        "run-1",
        &json!({
            "subject": "prod-db-01",
            "observedAt": ts(5),
            "outcome": "passed",
            "coverage": { "state": "complete" },
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(outbox_rows(&pool, &workspace).await.is_empty());

    // 2. Transition passed -> failed -> 1 event.
    let fail_body = json!({
        "subject": "prod-db-01",
        "observedAt": ts(4),
        "outcome": "failed",
        "coverage": { "state": "complete" },
    });
    let (status, failed_resp) = push_custom_result(
        &app,
        &token_value,
        "backups.restore-tested",
        "run-2",
        &fail_body,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{failed_resp}");
    let failed_id = failed_resp["resultId"].as_str().unwrap().to_owned();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].event_kind,
        NotificationEventKind::CheckFailed.as_str()
    );
    assert_eq!(rows[0].target_id, failed_id);
    assert_eq!(rows[0].target_title, "Backup restore tested");
    assert_eq!(rows[0].link_path, format!("/evidence?check={failed_id}"));
    assert_eq!(rows[0].payload.0["source"], "custom_rule");
    assert_eq!(rows[0].payload.0["status"], "failed");
    assert_eq!(rows[0].payload.0["previousStatus"], "passed");
    assert!(rows[0].batch_key.is_some());

    // 3. Idempotent replay (same key) -> 0 new events.
    let (status, _) = push_custom_result(
        &app,
        &token_value,
        "backups.restore-tested",
        "run-2",
        &fail_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 1);

    // 4. Staying failed (new key, later observedAt) -> 0 new events.
    let (status, _) = push_custom_result(
        &app,
        &token_value,
        "backups.restore-tested",
        "run-3",
        &json!({
            "subject": "prod-db-01",
            "observedAt": ts(3),
            "outcome": "failed",
            "coverage": { "state": "complete" },
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 1);

    // 5. Transition failed -> insufficient_evidence (incomplete coverage) -> 1 new event.
    let (status, insuff_resp) = push_custom_result(
        &app,
        &token_value,
        "backups.restore-tested",
        "run-4",
        &json!({
            "subject": "prod-db-01",
            "observedAt": ts(2),
            "outcome": "passed",
            "coverage": { "state": "incomplete", "reason": "One shard timed out." },
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{insuff_resp}");
    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].payload.0["status"], "insufficient_evidence");
    assert_eq!(rows[1].payload.0["previousStatus"], "failed");

    // 6. Staying insufficient_evidence -> 0 new events.
    let (status, _) = push_custom_result(
        &app,
        &token_value,
        "backups.restore-tested",
        "run-5",
        &json!({
            "subject": "prod-db-01",
            "observedAt": ts(1),
            "outcome": "passed",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 2);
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
async fn historical_backfill_long_check_id_truncation_and_demo_guard() {
    // 1. Boundary check on check_failed_dedupe_key truncation (EVENT_DEDUPE_KEY_MAX = 227).
    let max_direct_len = EVENT_DEDUPE_KEY_MAX - "check_failed:".len();
    let boundary_direct = "a".repeat(max_direct_len);
    let direct_key = check_failed_dedupe_key(&boundary_direct);
    assert_eq!(direct_key, format!("check_failed:{boundary_direct}"));
    assert_eq!(direct_key.len(), EVENT_DEDUPE_KEY_MAX);

    let boundary_hashed = "a".repeat(max_direct_len + 1);
    let hashed_key = check_failed_dedupe_key(&boundary_hashed);
    assert!(hashed_key.starts_with("check_failed:sha256:"));
    assert_eq!(hashed_key.len(), "check_failed:sha256:".len() + 64);
    assert!(hashed_key.len() <= EVENT_DEDUPE_KEY_MAX);

    let pool = connect().await;
    let workspace = new_workspace(&pool).await;

    // 2. Real PostgreSQL insert of a long check_id (> 227 chars) obeys 0204's dedupe_key limit
    //    and deduplicates deterministically on replay.
    let long_id = format!("long-check-{}", "x".repeat(240));
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'Long ID check', 'Synthetic', 'acme/repo', statement_timestamp(), 'failed', 'Rule')",
    )
    .bind(&workspace)
    .bind(&long_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let first_emit = emit_check_failed_if_eligible(
        &mut tx,
        &workspace,
        &long_id,
        "Long ID check",
        Outcome::Failed,
        "check_failed:long:1",
        CheckAlertSubject::Standalone {
            provider: Some(Provider::Aws),
            target_name: "acme/repo",
        },
    )
    .await
    .unwrap();
    let second_emit = emit_check_failed_if_eligible(
        &mut tx,
        &workspace,
        &long_id,
        "Long ID check",
        Outcome::Failed,
        "check_failed:long:1",
        CheckAlertSubject::Standalone {
            provider: Some(Provider::Aws),
            target_name: "acme/repo",
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(first_emit);
    assert!(!second_emit);

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].target_id, long_id);
    assert!(rows[0].dedupe_key.starts_with("check_failed:sha256:"));
    assert!(rows[0].dedupe_key.len() <= EVENT_DEDUPE_KEY_MAX);

    // 3. Historical backfill (has_newer = true): a newer Passing check already exists for the
    //    subject, so recording an older Failed check must emit 0 events.
    let now = Utc::now();
    let newer_pass = aws_check(
        RULE_A,
        "backfill-acct",
        Outcome::Passed,
        Coverage::complete(),
        now - Duration::hours(1),
        now - Duration::hours(1),
    );
    let older_fail = aws_check(
        RULE_A,
        "backfill-acct",
        Outcome::Failed,
        Coverage::complete(),
        now - Duration::hours(6),
        now - Duration::hours(6),
    );
    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &workspace, &newer_pass)
        .await
        .unwrap();
    store::record(&mut tx, &workspace, &older_fail)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        1,
        "older failed check backfilled behind a newer check must be suppressed by has_newer"
    );

    // 4. Demo workspace check emission returns false without touching notification_events.
    let mut tx = pool.begin().await.unwrap();
    let demo_emitted = emit_check_failed_if_eligible(
        &mut tx,
        DEMO_WORKSPACE,
        "demo-check-1",
        "Demo check",
        Outcome::Failed,
        "check_failed:demo:1",
        CheckAlertSubject::Standalone {
            provider: Some(Provider::Aws),
            target_name: "demo",
        },
    )
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    assert!(!demo_emitted);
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

struct FailingMultiDomainDns;

impl DnsResolver for FailingMultiDomainDns {
    fn txt<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, DnsRead> {
        // Sleep synchronously before returning the future so unfixed `run_domain` allocates
        // distinct `started_at` timestamps across domains polled by `join_all`.
        std::thread::sleep(std::time::Duration::from_millis(3));
        Box::pin(async { Ok(Answer::none()) })
    }

    fn dnssec<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, Dnssec> {
        Box::pin(async { Dnssec::NotSigned })
    }

    fn describe(&self) -> &str {
        "stub failing multi-domain resolver"
    }
}

struct PartialOrgGcpFetch;

impl google_cloud::source::Fetch for PartialOrgGcpFetch {
    async fn fetch(
        &self,
        request: google_cloud::source::Request,
    ) -> Result<Value, google_cloud::source::SourceError> {
        let url = request.url();
        if url.contains("/v3/projects?parent=organizations/123456789012") {
            return Ok(json!({
                "projects": [{
                    "name": "projects/1001",
                    "projectId": "project-read-1",
                    "displayName": "Project Read One",
                    "state": "ACTIVE"
                }]
            }));
        }
        if url.contains("/v3/folders?parent=organizations/123456789012") {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            return Err(google_cloud::source::SourceError::PermissionDenied);
        }
        Err(google_cloud::source::SourceError::PermissionDenied)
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
        .collect();
    assert_eq!(
        azure_batches.len(),
        1,
        "all Azure checks from one multi-subscription run must share one batch_key: {azure_batches:?}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn email_domain_multi_domain_run_shares_one_batch_key() {
    let pool = connect().await;
    let ws_email = new_workspace(&pool).await;
    let resolver: Arc<dyn DnsResolver> = Arc::new(FailingMultiDomainDns);
    let email_app = test_app(&pool).layer(Extension(resolver));
    let admin = login(&pool, &email_app, &ws_email, "admin", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&ws_email)
    .bind("admin")
    .bind(&[Preset::Administrator][..])
    .execute(&pool)
    .await
    .unwrap();
    for name in ["one.example", "two.example"] {
        let (status, body) = call_session(
            &email_app,
            Method::POST,
            "/api/email-domains",
            &admin,
            Some(json!({
                "name": name,
                "sendsMail": true,
                "selectors": [],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, body) = call_session(
        &email_app,
        Method::POST,
        "/api/email-domains/run",
        &admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    for _ in 0..100 {
        let done: i64 =
            sqlx::query_scalar("SELECT count(*) FROM email_domain_runs WHERE workspace_id = $1")
                .bind(&ws_email)
                .fetch_one(&pool)
                .await
                .unwrap();
        if done >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let email_rows: Vec<OutboxRow> = outbox_rows(&pool, &ws_email)
        .await
        .into_iter()
        .filter(|row| row.event_kind == NotificationEventKind::CheckFailed.as_str())
        .collect();
    let email_targets: BTreeSet<&str> = email_rows
        .iter()
        .filter_map(|row| row.payload.0["targetName"].as_str())
        .collect();
    assert!(
        email_targets.contains("one.example") && email_targets.contains("two.example"),
        "expected check_failed alerts for both domains, got {email_targets:?}"
    );
    let email_batches: BTreeSet<&str> = email_rows
        .iter()
        .map(|row| row.batch_key.as_deref().unwrap())
        .collect();
    assert_eq!(
        email_batches.len(),
        1,
        "all Email domain checks from one sweep must share one batch_key: {email_batches:?}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn google_cloud_partial_org_run_shares_one_batch_key() {
    let pool = connect().await;
    let ws_gcp = new_workspace(&pool).await;
    let seed_time = Utc::now() - Duration::hours(2);
    let prior_unread_project = CheckResult::new(
        Collection {
            rule: google_cloud::rules::RULES[0],
            target: Target {
                id: "project-unread-2".to_owned(),
                name: "Project Unread Two".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec!["project-unread-2".to_owned()],
                window_from: None,
                as_of: seed_time,
                collector_version: "gcp-test@1",
                started_at: seed_time,
                finished_at: seed_time,
            },
            coverage: Coverage::complete(),
        },
        Outcome::Passed,
        vec![],
        "Prior passing Google Cloud check.".to_owned(),
    );
    let mut tx = pool.begin().await.unwrap();
    store::record(&mut tx, &ws_gcp, &prior_unread_project)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let gcp_config = google_cloud::Config {
        workspace: ws_gcp.clone(),
        scope: google_cloud::Scope::Organization("123456789012".to_owned()),
        credentials: google_cloud::auth::Credentials::Impersonate {
            service_account: "audit@project-read-1.iam.gserviceaccount.com".to_owned(),
        },
        parameters: google_cloud::Parameters::default(),
    };
    let gcp_summary =
        google_cloud::run::collect_and_record(&pool, &gcp_config, &PartialOrgGcpFetch, None)
            .await
            .unwrap();
    assert_eq!(gcp_summary.projects, 1);

    let gcp_rows = outbox_rows(&pool, &ws_gcp).await;
    let gcp_targets: BTreeSet<&str> = gcp_rows
        .iter()
        .filter_map(|row| row.payload.0["targetName"].as_str())
        .collect();
    assert!(
        gcp_targets.contains("Project Read One") && gcp_targets.contains("Project Unread Two"),
        "expected alerts for both read and unread Google Cloud projects, got {gcp_targets:?}"
    );
    let gcp_batches: BTreeSet<&str> = gcp_rows
        .iter()
        .map(|row| row.batch_key.as_deref().unwrap())
        .collect();
    assert_eq!(
        gcp_batches.len(),
        1,
        "read and unread projects in one partial GCP org run must share one batch_key: {gcp_batches:?}"
    );
}

#[derive(Clone)]
struct ScheduledGithubFixture {
    pool: PgPool,
    workspace: String,
    merged: Arc<Vec<DateTime<Utc>>>,
    worker_observed_batches: Arc<Mutex<Vec<Option<String>>>>,
}

async fn scheduled_github_listing(
    Fixture(source): Fixture<ScheduledGithubFixture>,
    Json(request): Json<ListingRequest>,
) -> Response {
    // Simulate the 30-second notification worker processing Window 1's committed events while
    // Window 2 is still fetching from GitHub.
    let processed: Vec<Option<String>> = sqlx::query_scalar(
        "UPDATE notification_events
         SET processed_at = statement_timestamp()
         WHERE workspace_id = $1
           AND event_kind = 'check_failed'
           AND processed_at IS NULL
         RETURNING batch_key",
    )
    .bind(&source.workspace)
    .fetch_all(&source.pool)
    .await
    .unwrap();
    if !processed.is_empty() {
        source
            .worker_observed_batches
            .lock()
            .unwrap()
            .extend(processed);
    }

    let page = request.page();
    let ts = |value: DateTime<Utc>| value.to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut pulls: Vec<(u64, DateTime<Utc>, DateTime<Utc>)> = source
        .merged
        .iter()
        .enumerate()
        .map(|(idx, merged)| ((idx + 1) as u64, *merged + TimeDelta::minutes(1), *merged))
        .collect();
    pulls.sort_by(|left, right| right.1.cmp(&left.1).then(right.0.cmp(&left.0)));
    let rows: Vec<Value> = pulls
        .iter()
        .skip((page - 1) * 100)
        .take(100)
        .map(|(number, updated, merged)| {
            let merged_str = ts(*merged);
            fake_listing::pull(
                1_000 + number,
                *number,
                (987, "example/app"),
                &ts(*updated),
                Some(&merged_str),
            )
        })
        .collect();
    Json(fake_listing::page(page, rows, pulls.len() > page * 100)).into_response()
}

async fn scheduled_github_pull_detail(
    Fixture(source): Fixture<ScheduledGithubFixture>,
    UrlPath(number): UrlPath<u64>,
) -> Response {
    let Some(merged) = usize::try_from(number)
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|idx| source.merged.get(idx).copied())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Json(json!({
        "id": 1_000 + number,
        "number": number,
        "base": { "repo": { "id": 987, "full_name": "example/app" } },
        "head": { "sha": HEAD_SHA },
        "user": { "id": 1 },
        "merged": true,
        "merged_at": merged.to_rfc3339_opts(SecondsFormat::Secs, true),
    }))
    .into_response()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn scheduled_github_run_batches_catch_up_windows_and_settings_without_rewriting_keys() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let generation = crate::oidc_store::activate_policy(&pool, Some(&[0x4a; 32]), false)
        .await
        .unwrap()
        .unwrap();
    let mut access_policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    access_policy.oidc = Some(OidcSessionPolicy {
        issuer: "https://issuer.example.invalid".into(),
        acr: "fixture-mfa".into(),
        generation,
    });

    let workspace = new_workspace(&pool).await;
    let now_whole = DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap();
    let start = now_whole - TimeDelta::hours(25);
    let due = start + TimeDelta::hours(24);
    // 55 unapproved merged PRs exceed the 50-PR per-window limit, forcing >= 2 catch-up windows.
    let merged: Vec<DateTime<Utc>> = (1..=55)
        .map(|i| start + TimeDelta::minutes(i * 20))
        .collect();

    let worker_observed_batches = Arc::new(Mutex::new(Vec::new()));
    let fixture = ScheduledGithubFixture {
        pool: pool.clone(),
        workspace: workspace.clone(),
        merged: Arc::new(merged),
        worker_observed_batches: Arc::clone(&worker_observed_batches),
    };
    let router = Router::new()
        .route(
            "/app/installations/{installation}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({ "token": "synthetic-installation-token" })),
                )
            }),
        )
        .route(
            "/installation/repositories",
            get(|| async {
                Json(json!({
                    "total_count": 1,
                    "repositories": [{ "id": 987, "full_name": "example/app" }]
                }))
            }),
        )
        .route("/graphql", post(scheduled_github_listing))
        .route(
            "/repos/example/app/pulls/{number}",
            get(scheduled_github_pull_detail),
        )
        .route(
            "/repos/example/app/pulls/{number}/reviews",
            get(|| async { Json(json!([])) }),
        )
        .route(
            "/repos/example/app/issues/{number}/events",
            get(|| async { Json(json!([])) }),
        )
        .with_state(fixture);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let installation_id = NonZeroU64::new(2).unwrap();
    let repository_id = NonZeroU64::new(987).unwrap();
    let connection = GithubConnection::fixture(
        workspace.clone(),
        AppCredentials::new(
            NonZeroU64::MIN,
            installation_id,
            crate::test_support::rsa_private_key_pem(),
        )
        .unwrap(),
        GitHubTransport::with_api(api).unwrap(),
    );
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: access_policy,
        oidc: None,
        github: Some(Arc::new(connection)),
    };

    let mut tx = pool.begin().await.unwrap();
    github_schedules::configure(
        &mut tx,
        &workspace,
        Some(GithubScheduleScope {
            installation_id,
            repository_id,
        }),
        24,
        true,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    sqlx::query(
        "UPDATE github_check_schedules
         SET start_at = $2, next_due_at = $3, lease_expires_at = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .bind(start)
    .bind(due)
    .execute(&pool)
    .await
    .unwrap();

    let settings = github_schedule::settings().unwrap();
    assert!(github_schedule::run_once(&state, &settings).await.unwrap());
    server.abort();

    let window_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM github_collection_runs
         WHERE workspace_id = $1 AND failure IS NULL",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        window_count >= 2,
        "scheduled catch-up must split into >= 2 windows, got {window_count}"
    );

    let expected_batch = format!(
        "check_failed:github:schedule:{}:{}",
        installation_id,
        due.timestamp_micros()
    );

    // Mid-run worker must have already seen Window 1's events under the final scheduled batch_key.
    let observed_mid_run = worker_observed_batches.lock().unwrap().clone();
    assert!(
        !observed_mid_run.is_empty(),
        "simulated worker must process Window 1's events before Window 2 finishes"
    );
    for batch in &observed_mid_run {
        assert_eq!(
            batch.as_deref(),
            Some(expected_batch.as_str()),
            "Window 1 events must already carry the final scheduled batch_key at commit time"
        );
    }

    #[derive(sqlx::FromRow)]
    struct ScheduledEventRow {
        batch_key: Option<String>,
        processed_at: Option<DateTime<Utc>>,
        payload: DbJson<Value>,
    }

    let check_rows: Vec<ScheduledEventRow> = sqlx::query_as(
        "SELECT batch_key, processed_at, payload
         FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'check_failed'
         ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();

    let pr_processed = check_rows
        .iter()
        .filter(|row| {
            row.processed_at.is_some() && row.payload.0["ruleId"] == "github.change-approval"
        })
        .count();
    let pr_unprocessed = check_rows
        .iter()
        .filter(|row| {
            row.processed_at.is_none() && row.payload.0["ruleId"] == "github.change-approval"
        })
        .count();
    let settings_count = check_rows
        .iter()
        .filter(|row| row.payload.0["ruleId"] != "github.change-approval")
        .count();

    assert!(
        pr_processed > 0,
        "Window 1 PR events must be present and processed"
    );
    assert!(
        pr_unprocessed > 0,
        "Window 2 PR events must be present and unprocessed"
    );
    assert!(
        settings_count > 0,
        "scheduled run must also emit GitHub settings check_failed events"
    );

    let all_batches: BTreeSet<&str> = check_rows
        .iter()
        .map(|row| row.batch_key.as_deref().unwrap())
        .collect();
    assert_eq!(
        all_batches,
        BTreeSet::from([expected_batch.as_str()]),
        "every PR capture window and settings check of one scheduled GitHub run must share one batch_key"
    );
}
