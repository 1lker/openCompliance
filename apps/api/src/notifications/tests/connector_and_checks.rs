//! Integration tests for connector health degradation/revocation alerts (`connector_attention`)
//! and batched failed/insufficient-evidence check alerts (`check_failed`) written to the
//! transactional `notification_events` outbox (IAN-853, NOTIF-5).

use std::{num::NonZeroU64, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use open_compliance_core::notification_events::{
    NotificationCategory, NotificationEventKind, RecipientScope,
};
use open_compliance_google_workspace::{AccountObservation, Scope, SourceError};
use serde_json::{Value, json};
use sqlx::{PgPool, types::Json as DbJson};
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target, google,
        health::{self, HealthChange, HealthState},
        imported::{
            ImportedCheckResult, ImportedCollection, ImportedCollectionRun, ImportedRuleIdentity,
            record_in_tx,
        },
        store,
    },
    github_approval::{ApprovalSnapshot, CommitSha, Review, ReviewState},
    github_store,
    github_transport::{Capture, Repository, WindowCaptures},
    github_window_store,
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
            access: AccessPolicy::private_for_tests(vec![ORIGIN.to_owned()]),
            evidence_store: None,
            connector_inventory_store: None,
            github: None,
            google: None,
            google_cloud: None,
            slack: None,
            azure: None,
            aws: None,
            entra: None,
            okta: None,
            rippling: None,
            bamboohr: None,
            deel: None,
            intune: None,
            jamf_pro: None,
            kandji: None,
            crowdstrike_falcon: None,
            microsoft_defender_endpoint: None,
            datadog: None,
            knowbe4: None,
            onepassword: None,
            pagerduty: None,
            jira: None,
            linear: None,
            snyk: None,
            jumpcloud: None,
            supabase: None,
            vercel: None,
            cloudflare: None,
            netlify: None,
            heroku: None,
            render: None,
            digitalocean: None,
            mongodb_atlas: None,
            azure_devops: None,
            bitbucket: None,
            gitlab: None,
            email_domains: false,
            encryption_secret: None,
            notifications: None,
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
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie);
    if body.is_some() {
        builder = builder
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json");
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
    assert_eq!(first.category, NotificationCategory::ConnectorHealth.as_str());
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
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].payload.0["state"], "degraded");
    assert_eq!(rows[1].payload.0["previousState"], "verified");
    assert_eq!(rows[1].payload.0["reason"], "rate_limit");
    assert_ne!(rows[0].dedupe_key, rows[1].dedupe_key);

    // Connectors using health::record (such as Slack) also emit once on transition and 0 when
    // staying in the same attention state.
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
    tx.commit().await.unwrap();

    let all_rows = outbox_rows(&pool, &workspace).await;
    let slack_rows: Vec<&OutboxRow> = all_rows
        .iter()
        .filter(|row| row.target_id == "slack")
        .collect();
    assert_eq!(slack_rows.len(), 1);
    assert_eq!(slack_rows[0].target_title, "Slack");
    assert_eq!(slack_rows[0].link_path, "/slack");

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
    let digest = review["evidenceRevisionDigest"].as_str().unwrap().to_owned();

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

    let make_imported =
        |rule_id: &str, target_id: &str, outcome: Outcome, coverage: Coverage, at: DateTime<Utc>| {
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
    assert_eq!(rows[0].event_kind, NotificationEventKind::CheckFailed.as_str());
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
            "scopes": ["custom_rule_results:write"],
            "customRules": ["backups.restore-tested"],
            "expiresOn": register["expiry"]["defaultExpiresOn"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created_token}");
    let token_value = created_token["value"].as_str().unwrap().to_owned();

    let now = Utc::now();
    let ts = |hours_ago: i64| (now - Duration::hours(hours_ago)).to_rfc3339_opts(SecondsFormat::Secs, true);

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
    assert_eq!(rows[0].event_kind, NotificationEventKind::CheckFailed.as_str());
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
