use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{Extension, Router, http::StatusCode};
use chrono::{Days, NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

use super::{
    config::{self, Config, Smtp, SmtpSecurity, Webhook},
    message::{Message, SIGNATURE_HEADER, TIMESTAMP_HEADER, WEBHOOK_VERSION, sign, verify},
    worker,
};
use crate::{
    AppState,
    access::{AccessPolicy, Role},
    control_register::{
        TODAY_UTC,
        tests::{ORIGIN, call, sign_in},
    },
    members,
    my_work::{DueWork, WorkGroups, tests::seed},
};

const NOTIFICATIONS: &str = "/api/notifications";
const TEST_SEND: &str = "/api/notifications/test";
const WEBHOOK_SECRET: &[u8] = b"synthetic-webhook-secret-of-32-bytes-or-more";
const SMTP_PASSWORD: &str = "synthetic-smtp-password";
const EVIDENCE_TEXT: &str = "Synthetic evidence text from the payroll export";
const DIGEST: &str = "sha256:4be1a0c5d2e94f7a8b6c3d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2c09a";
const CHECK_ID: &str = "chk-7f3a9c2e1b4d";

/// Delivery runs read and write every workspace, so the database-backed tests here run one
/// at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn pool() -> PgPool {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    pool
}

fn unique(prefix: &str) -> String {
    let nanos = Utc::now().timestamp_nanos_opt().unwrap();
    format!("{prefix}-{nanos:x}")
}

fn config(smtp_port: Option<u16>, webhook: Option<String>) -> Config {
    Config {
        smtp: smtp_port.map(|port| Smtp {
            host: "127.0.0.1".into(),
            port,
            security: SmtpSecurity::None,
            from: "Open Compliance <notifications@northwind.example>".into(),
            credentials: None,
        }),
        webhook: webhook.map(|url| Webhook {
            url: url.parse().unwrap(),
            secret: WEBHOOK_SECRET.to_vec(),
        }),
        public_origin: ORIGIN.into(),
        due_soon_days: Some(1),
        incomplete_runs: config::DEFAULT_INCOMPLETE_RUNS,
        digest_hour_utc: 0,
        max_attempts: 2,
        retry_after: Duration::ZERO,
    }
}

fn app(pool: &PgPool, config: Option<Config>) -> Router {
    let router = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    match config {
        Some(config) => router.layer(Extension(Arc::new(config))),
        None => router,
    }
}

/// An in-process SMTP server that accepts every message and keeps its raw text.
async fn fake_smtp() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = received.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let sink = sink.clone();
            tokio::spawn(async move {
                let _ = smtp_session(stream, sink).await;
            });
        }
    });
    (port, received)
}

async fn smtp_session(stream: TcpStream, sink: Arc<Mutex<Vec<String>>>) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    write.write_all(b"220 synthetic.example ESMTP\r\n").await?;
    let mut data: Option<String> = None;
    while let Some(line) = lines.next_line().await? {
        if let Some(message) = data.as_mut() {
            if line == "." {
                sink.lock().unwrap().push(data.take().unwrap_or_default());
                write.write_all(b"250 queued\r\n").await?;
            } else {
                message.push_str(&line);
                message.push('\n');
            }
            continue;
        }
        let command = line.to_ascii_uppercase();
        let reply: &[u8] = if command.starts_with("EHLO") || command.starts_with("HELO") {
            b"250 synthetic.example\r\n"
        } else if command.starts_with("DATA") {
            data = Some(String::new());
            b"354 go ahead\r\n"
        } else if command.starts_with("QUIT") {
            write.write_all(b"221 bye\r\n").await?;
            return Ok(());
        } else {
            b"250 ok\r\n"
        };
        write.write_all(reply).await?;
    }
    Ok(())
}

/// A port with nothing listening on it.
async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

async fn member(pool: &PgPool, workspace: &str, member: &str, role: Role, email: Option<&str>) {
    crate::access::grant(
        &mut *pool.acquire().await.unwrap(),
        workspace,
        member,
        role,
        None,
    )
    .await
    .unwrap();
    members::store::save_profile(
        &mut *pool.acquire().await.unwrap(),
        workspace,
        member,
        "Priya Shah",
        email,
        None,
    )
    .await
    .unwrap();
}

async fn today(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An assignee with one request due tomorrow and one overdue.
async fn assignee_with_work(pool: &PgPool, workspace: &str, assignee: &str, email: &str) {
    member(pool, workspace, assignee, Role::Operator, Some(email)).await;
    let day = today(pool).await;
    // Control reviews fall outside the digest, so only the two requests are listed.
    let review = day.checked_add_days(Days::new(400)).unwrap();
    let tomorrow = seed::control(pool, workspace, assignee, "Access review", review).await;
    seed::evidence_request(
        pool,
        workspace,
        tomorrow,
        assignee,
        EVIDENCE_TEXT,
        day.checked_add_days(Days::new(1)).unwrap(),
    )
    .await;
    let overdue = seed::control(pool, workspace, assignee, "Backup restore test", review).await;
    seed::evidence_request(
        pool,
        workspace,
        overdue,
        assignee,
        "Upload the restore log",
        day.checked_sub_days(Days::new(3)).unwrap(),
    )
    .await;
}

async fn deliveries(
    pool: &PgPool,
    workspace: &str,
) -> Vec<(String, String, String, i32, Option<String>)> {
    sqlx::query_as(
        "SELECT event, channel, status, attempts, failure FROM notification_deliveries
         WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn received_by(received: &Arc<Mutex<Vec<String>>>, address: &str) -> Vec<String> {
    received
        .lock()
        .unwrap()
        .iter()
        .filter(|message| message.contains(address))
        .cloned()
        .collect()
}

async fn deliver(pool: &PgPool, config: &Config, workspace: &str) {
    while worker::deliver_due(pool, config, Some(workspace))
        .await
        .unwrap()
        > 0
    {}
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn digest_lists_work_due_tomorrow_and_overdue_with_links_that_require_sign_in() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let (port, received) = fake_smtp().await;
    let config = config(Some(port), None);
    let workspace = unique("notify-digest");
    let address = format!("{workspace}@northwind.example");
    assignee_with_work(&pool, &workspace, "priya", &address).await;

    worker::prepare_digests(&pool, &config).await.unwrap();
    deliver(&pool, &config, &workspace).await;

    let messages = received_by(&received, &address);
    assert_eq!(messages.len(), 1);
    let message = &messages[0];
    assert_eq!(
        message
            .lines()
            .filter(|line| line.starts_with("- "))
            .count(),
        2
    );
    assert!(message.contains("Access review"));
    assert!(message.contains("Backup restore test"));
    let link = format!("{ORIGIN}/?view=my-work");
    assert!(message.contains(&link));
    assert_eq!(
        deliveries(&pool, &workspace).await,
        vec![("work_digest".into(), "email".into(), "sent".into(), 1, None)]
    );

    // The link opens the signed-in queue: without a session it is refused, with one it lists both.
    let app = app(&pool, Some(config));
    let (status, _) = call(&app, "/api/my-work", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let cookie = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let (status, body) = call(&app, "/api/my-work", Some(&cookie), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["groups"]["overdue"]["total"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_repeated_or_concurrent_digest_run_sends_no_second_digest() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let (port, received) = fake_smtp().await;
    let config = config(Some(port), None);
    let workspace = unique("notify-twice");
    let address = format!("{workspace}@northwind.example");
    assignee_with_work(&pool, &workspace, "priya", &address).await;

    let (first, second) = tokio::join!(
        worker::prepare_digests(&pool, &config),
        worker::prepare_digests(&pool, &config)
    );
    first.unwrap();
    second.unwrap();
    worker::run_once(&pool, &config).await.unwrap();
    deliver(&pool, &config, &workspace).await;
    worker::run_once(&pool, &config).await.unwrap();

    assert_eq!(received_by(&received, &address).len(), 1);
    assert_eq!(deliveries(&pool, &workspace).await.len(), 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn incomplete_collection_twice_in_a_row_notifies_operators_once() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let (port, received) = fake_smtp().await;
    let config = config(Some(port), None);
    let workspace = unique("notify-collect");
    let address = format!("{workspace}@northwind.example");
    member(&pool, &workspace, "olivia", Role::Operator, Some(&address)).await;
    member(
        &pool,
        &workspace,
        "pat",
        Role::Participant,
        Some("pat@northwind.example"),
    )
    .await;
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, 1, 1, statement_timestamp() - interval '10 days', 24, true, statement_timestamp())",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let run = |id: i64, complete: bool| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            sqlx::query(
                "INSERT INTO github_scheduled_check_runs
                     (workspace_id, id, installation_id, repository_id, due_at, window_from, rule_version,
                      outcome, complete, reason)
                 VALUES ($1, $2, 1, 1, statement_timestamp() - make_interval(days => 10 - $2::int),
                         statement_timestamp() - interval '11 days', 'synthetic',
                         CASE WHEN $3 THEN 'passed' ELSE 'insufficient_evidence' END::check_status, $3,
                         CASE WHEN $3 THEN NULL ELSE 'source_timeout' END)",
            )
            .bind(&workspace)
            .bind(id)
            .bind(complete)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let alerts = |pool: PgPool, workspace: String| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM notification_deliveries
             WHERE workspace_id = $1 AND event = 'collection_incomplete'",
        )
        .bind(workspace)
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    run(1, true).await;
    run(2, false).await;
    worker::prepare_collection_alerts(&pool, &config)
        .await
        .unwrap();
    assert_eq!(alerts(pool.clone(), workspace.clone()).await, 0);

    run(3, false).await;
    for _ in 0..3 {
        worker::prepare_collection_alerts(&pool, &config)
            .await
            .unwrap();
    }
    run(4, false).await;
    worker::prepare_collection_alerts(&pool, &config)
        .await
        .unwrap();
    deliver(&pool, &config, &workspace).await;
    assert_eq!(alerts(pool.clone(), workspace.clone()).await, 1);
    assert_eq!(received_by(&received, &address).len(), 1);
    assert!(received_by(&received, "pat@northwind.example").is_empty());

    // A complete run ends the streak; the next streak notifies again.
    run(5, true).await;
    run(6, false).await;
    run(7, false).await;
    worker::prepare_collection_alerts(&pool, &config)
        .await
        .unwrap();
    assert_eq!(alerts(pool.clone(), workspace.clone()).await, 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn unreachable_smtp_is_logged_retried_a_bounded_number_of_times_and_the_app_keeps_working() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let config = config(Some(closed_port().await), None);
    let workspace = unique("notify-down");
    assignee_with_work(&pool, &workspace, "priya", "priya@northwind.example").await;

    worker::prepare_digests(&pool, &config).await.unwrap();
    assert_eq!(
        worker::deliver_due(&pool, &config, Some(&workspace))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        deliveries(&pool, &workspace).await,
        vec![(
            "work_digest".into(),
            "email".into(),
            "pending".into(),
            1,
            Some("unreachable".into())
        )]
    );
    deliver(&pool, &config, &workspace).await;
    assert_eq!(
        deliveries(&pool, &workspace).await,
        vec![(
            "work_digest".into(),
            "email".into(),
            "failed".into(),
            2,
            Some("unreachable".into())
        )]
    );
    // No further attempt once the limit is reached.
    assert_eq!(
        worker::deliver_due(&pool, &config, Some(&workspace))
            .await
            .unwrap(),
        0
    );

    let app = app(&pool, Some(config));
    let cookie = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let (status, _) = call(&app, "/api/my-work", Some(&cookie), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(&app, NOTIFICATIONS, Some(&cookie), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["deliveries"][0]["status"], "failed");
    assert_eq!(body["deliveries"][0]["failure"], "unreachable");
    assert_eq!(body["deliveries"][0]["attempts"], 2);
    assert_eq!(body["deliveries"][0]["recipientName"], "Priya Shah");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_deactivated_member_receives_nothing() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let (port, received) = fake_smtp().await;
    let config = config(Some(port), None);
    let workspace = unique("notify-left");
    let gone = format!("{workspace}-gone@northwind.example");
    let leaving = format!("{workspace}-leaving@northwind.example");
    member(&pool, &workspace, "olivia", Role::Operator, None).await;
    assignee_with_work(&pool, &workspace, "gone", &gone).await;
    assignee_with_work(&pool, &workspace, "leaving", &leaving).await;
    let deactivate = |member: &'static str| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            members::store::deactivate(&mut tx, &workspace, member, "olivia")
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    };

    // Deactivated before the digest: nothing is prepared.
    deactivate("gone").await;
    worker::prepare_digests(&pool, &config).await.unwrap();
    // Deactivated after the digest was queued: it is suppressed, not sent.
    deactivate("leaving").await;
    deliver(&pool, &config, &workspace).await;

    assert!(received_by(&received, &gone).is_empty());
    assert!(received_by(&received, &leaving).is_empty());
    assert_eq!(
        deliveries(&pool, &workspace).await,
        vec![(
            "work_digest".into(),
            "email".into(),
            "suppressed".into(),
            1,
            Some("member_inactive".into())
        )]
    );
}

fn fixture_groups() -> WorkGroups {
    let item = |title: &str, due_on: &str| {
        json!({
            "kind": "evidence_request", "primaryAction": "upload_evidence", "id": "41",
            "parentId": "7", "revision": 3, "checkId": CHECK_ID,
            "evidenceRevisionDigest": DIGEST, "title": title, "detail": EVIDENCE_TEXT,
            "dueOn": due_on, "waitingSince": null
        })
    };
    let group =
        |items: Vec<Value>| json!({ "total": items.len(), "items": items, "nextCursor": null });
    serde_json::from_value(json!({
        "overdue": group(vec![item("Backup restore test", "2026-11-28")]),
        "dueSoon": group(vec![item("Access review", "2026-12-04")]),
        "upcoming": group(vec![]),
        "waiting": group(vec![]),
        "noDate": group(vec![]),
    }))
    .unwrap()
}

#[test]
fn no_message_contains_evidence_text_a_digest_or_a_credential() {
    let digest = Message::digest(DueWork::from_groups(fixture_groups())).unwrap();
    let messages = [
        digest,
        Message::CollectionIncomplete {
            runs: 2,
            since: Utc::now(),
        },
        Message::Test,
    ];
    let secret = String::from_utf8(WEBHOOK_SECRET.to_vec()).unwrap();
    let forbidden = [
        EVIDENCE_TEXT,
        DIGEST,
        CHECK_ID,
        SMTP_PASSWORD,
        secret.as_str(),
    ];
    for message in &messages {
        let (subject, body) = message.email(ORIGIN);
        let stored = serde_json::to_string(message).unwrap();
        let webhook =
            String::from_utf8(message.webhook(ORIGIN, "northwind", 9, Some("priya"))).unwrap();
        for text in [subject, body, stored, webhook] {
            for value in forbidden {
                assert!(
                    !text.contains(value),
                    "{} leaks a forbidden value",
                    message.event()
                );
            }
        }
    }
}

#[test]
fn webhook_payload_is_versioned_and_signed_and_a_wrong_signature_is_refused() {
    let body = Message::Test.webhook(ORIGIN, "northwind", 9, Some("priya"));
    let payload: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["version"], WEBHOOK_VERSION);
    assert_eq!(payload["event"], "test");
    let timestamp = 1_764_748_800;
    let signature = sign(WEBHOOK_SECRET, timestamp, &body);
    assert!(verify(WEBHOOK_SECRET, timestamp, &body, &signature));
    assert!(!verify(
        b"another-secret-of-thirty-two-bytes!!",
        timestamp,
        &body,
        &signature
    ));
    assert!(!verify(WEBHOOK_SECRET, timestamp + 1, &body, &signature));
    let mut tampered = body.clone();
    tampered.push(b' ');
    assert!(!verify(WEBHOOK_SECRET, timestamp, &tampered, &signature));
    assert!(!verify(WEBHOOK_SECRET, timestamp, &body, "v1=00"));
}

#[test]
fn thresholds_are_settings_with_documented_defaults() {
    let secret = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(secret.path(), WEBHOOK_SECRET).unwrap();
    let path = secret.path().to_str().unwrap().to_owned();
    let channel = |key: &str| match key {
        "OPEN_COMPLIANCE_WEBHOOK_URL" => Some("https://hooks.northwind.example/compliance".into()),
        "OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE" => Some(path.clone()),
        _ => None,
    };
    let defaults = config::configure_with(&channel, ORIGIN, None)
        .unwrap()
        .unwrap();
    assert_eq!(defaults.incomplete_runs, config::DEFAULT_INCOMPLETE_RUNS);
    assert_eq!(defaults.digest_hour_utc, config::DEFAULT_DIGEST_HOUR_UTC);
    assert_eq!(defaults.max_attempts, config::DEFAULT_MAX_ATTEMPTS);
    assert_eq!(
        defaults.retry_after.as_secs(),
        u64::from(config::DEFAULT_RETRY_SECONDS)
    );

    let set = |key: &str| match key {
        "OPEN_COMPLIANCE_NOTIFY_INCOMPLETE_RUNS" => Some("3".into()),
        "OPEN_COMPLIANCE_NOTIFY_DIGEST_HOUR_UTC" => Some("6".into()),
        "OPEN_COMPLIANCE_NOTIFY_MAX_ATTEMPTS" => Some("5".into()),
        "OPEN_COMPLIANCE_NOTIFY_RETRY_SECONDS" => Some("60".into()),
        other => channel(other),
    };
    let chosen = config::configure_with(&set, ORIGIN, Some(2))
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            chosen.incomplete_runs,
            chosen.digest_hour_utc,
            chosen.max_attempts,
            chosen.retry_after.as_secs(),
            chosen.due_soon_days
        ),
        (3, 6, 5, 60, Some(2))
    );

    for (key, value) in [
        ("OPEN_COMPLIANCE_NOTIFY_INCOMPLETE_RUNS", "0"),
        ("OPEN_COMPLIANCE_NOTIFY_DIGEST_HOUR_UTC", "24"),
        ("OPEN_COMPLIANCE_NOTIFY_MAX_ATTEMPTS", "none"),
        ("OPEN_COMPLIANCE_NOTIFY_RETRY_SECONDS", "-1"),
        (
            "OPEN_COMPLIANCE_WEBHOOK_URL",
            "http://hooks.northwind.example/compliance",
        ),
        ("OPEN_COMPLIANCE_SMTP_HOST", "smtp.northwind.example"),
    ] {
        let invalid = |asked: &str| {
            if asked == key {
                Some(value.into())
            } else {
                channel(asked)
            }
        };
        assert!(
            config::configure_with(&invalid, ORIGIN, None).is_err(),
            "{key}"
        );
    }
    assert!(
        config::configure_with(&|_: &str| None, ORIGIN, None)
            .unwrap()
            .is_none()
    );

    let readme = include_str!("../../../../README.md");
    for key in config::SETTINGS {
        assert!(readme.contains(key), "{key} is not documented");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn delivery_log_and_test_send_are_operator_only_and_stay_in_their_workspace() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let receiver = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", receiver.local_addr().unwrap());
    let captured = Arc::new(Mutex::new(Vec::<(String, String, Vec<u8>)>::new()));
    let sink = captured.clone();
    let hook = Router::new().route(
        "/hook",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let sink = sink.clone();
                async move {
                    let header = |name: &str| headers[name].to_str().unwrap().to_owned();
                    sink.lock().unwrap().push((
                        header(TIMESTAMP_HEADER),
                        header(SIGNATURE_HEADER),
                        body.to_vec(),
                    ));
                    StatusCode::NO_CONTENT
                }
            },
        ),
    );
    tokio::spawn(async move { axum::serve(receiver, hook).await });
    let config = config(None, Some(url));
    let app = app(&pool, Some(config));
    let workspace = unique("notify-roles");
    let other = unique("notify-other");
    let operator = sign_in(&pool, &app, &workspace, "olivia", Role::Operator).await;
    let other_operator = sign_in(&pool, &app, &other, "omar", Role::Operator).await;

    let (status, body) = call(&app, TEST_SEND, Some(&operator), Some(json!({}))).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["deliveries"].as_array().unwrap().len(), 1);
    assert_eq!(body["settings"]["webhook"], true);
    assert_eq!(body["settings"]["email"], false);

    for (member, role) in [
        ("rhea", Role::Reviewer),
        ("tomas", Role::Tester),
        ("pat", Role::Participant),
    ] {
        let cookie = sign_in(&pool, &app, &workspace, member, role).await;
        let (status, _) = call(&app, NOTIFICATIONS, Some(&cookie), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(&app, TEST_SEND, Some(&cookie), Some(json!({}))).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _) = call(&app, NOTIFICATIONS, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = call(&app, NOTIFICATIONS, Some(&other_operator), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["deliveries"], json!([]));
    let (status, _) = call(
        &app,
        &format!("{NOTIFICATIONS}?after=x"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let unconfigured = self::app(&pool, None);
    let (status, body) = call(&unconfigured, NOTIFICATIONS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["settings"], Value::Null);
    let (status, _) = call(&unconfigured, TEST_SEND, Some(&operator), Some(json!({}))).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The spawned delivery reaches the receiver with a valid signature.
    let mut waited = 0;
    while captured.lock().unwrap().is_empty() && waited < 50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    let (timestamp, signature, body) = captured.lock().unwrap()[0].clone();
    let timestamp: i64 = timestamp.parse().unwrap();
    assert!(verify(WEBHOOK_SECRET, timestamp, &body, &signature));
    assert!(!verify(
        b"wrong-secret-wrong-secret-wrong-secret",
        timestamp,
        &body,
        &signature
    ));
}
