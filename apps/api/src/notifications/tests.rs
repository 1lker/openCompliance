use std::{
    future::Future,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{Extension, Router, http::StatusCode};
use chrono::{Days, NaiveDate, Utc};
use open_compliance_core::scratch_database::ScratchDatabase;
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

mod destinations;
mod github_installation;
mod invitation_email;
mod preferences;

const NOTIFICATIONS: &str = "/api/notifications";
const TEST_SEND: &str = "/api/notifications/test";
const WEBHOOK_SECRET: &[u8] = b"synthetic-webhook-secret-of-32-bytes-or-more";
const SMTP_PASSWORD: &str = "synthetic-smtp-password";
const EVIDENCE_TEXT: &str = "Synthetic evidence text from the payroll export";
const DIGEST: &str = "sha256:4be1a0c5d2e94f7a8b6c3d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2c09a";
const CHECK_ID: &str = "chk-7f3a9c2e1b4d";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

/// Runs a global-worker notification test (`prepare_digests` / `prepare_collection_alerts` /
/// `run_once`) in its own migrated scratch database cloned from the shared template so it neither
/// scans unrelated workspaces accumulated in `_main` nor needs process-wide serialization.
async fn with_isolated_pool<F, Fut>(prefix: &str, body: F)
where
    F: FnOnce(PgPool) -> Fut,
    Fut: Future<Output = ()>,
{
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR),
        prefix,
        body,
    )
    .await;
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
            from_app: false,
        }),
        webhook: webhook.map(|url| Webhook {
            url: url.parse().unwrap(),
            secret: WEBHOOK_SECRET.to_vec(),
        }),
        public_origin: ORIGIN.into(),
        due_soon_days: Some(1),
        digest_hour_utc: 0,
        max_attempts: 2,
        retry_after: Duration::ZERO,
    }
}

fn app_state(pool: &PgPool, github: Option<Arc<dyn std::any::Any + Send + Sync>>) -> AppState {
    AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github,
    }
}

fn app_with_state(state: AppState, config: Option<Config>) -> Router {
    let mut router = crate::app(state, Path::new("unused"));
    if let Some(config) = config {
        if let Some(days) = config.due_soon_days {
            router = router.layer(Extension(crate::config::DueSoonWindow(days)));
        }
        router = router.layer(Extension(Arc::new(config)));
    }
    router
}

fn app(pool: &PgPool, config: Option<Config>) -> Router {
    app_with_state(app_state(pool, None), config)
}

/// An in-process SMTP server that accepts every message and keeps its raw text.
async fn fake_smtp() -> (u16, Arc<Mutex<Vec<String>>>) {
    fake_smtp_answering(b"250 ok\r\n").await
}

/// The same server with its own answer to each recipient.
async fn fake_smtp_answering(recipient: &'static [u8]) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = received.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let sink = sink.clone();
            tokio::spawn(async move {
                let _ = smtp_session(stream, sink, recipient).await;
            });
        }
    });
    (port, received)
}

async fn smtp_session(
    stream: TcpStream,
    sink: Arc<Mutex<Vec<String>>>,
    recipient: &[u8],
) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    write.write_all(b"220 synthetic.example ESMTP\r\n").await?;
    let mut data: Option<String> = None;
    while let Some(line) = lines.next_line().await? {
        if let Some(message) = data.as_mut() {
            if line == "." {
                let message = data.take().unwrap_or_default();
                sink.lock().unwrap().push(message);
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
        } else if command.starts_with("RCPT") {
            recipient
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

type Captured = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

/// An in-process webhook receiver that keeps each request's timestamp, signature and body.
async fn webhook_receiver() -> (String, Captured) {
    let receiver = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", receiver.local_addr().unwrap());
    let captured = Captured::default();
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
    (url, captured)
}

async fn member(pool: &PgPool, workspace: &str, member: &str, role: Role, email: Option<&str>) {
    crate::access::grant(
        &mut pool.acquire().await.unwrap(),
        workspace,
        member,
        role,
        None,
    )
    .await
    .unwrap();
    members::store::save_profile(
        &mut pool.acquire().await.unwrap(),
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
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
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
    with_isolated_pool("oc_notify", |pool| async move {
        let (port, received) = fake_smtp().await;
        let config = config(Some(port), None);
        let workspace = unique("notify-digest");
        let address = format!("{workspace}@northwind.example");
        assignee_with_work(&pool, &workspace, "priya", &address).await;

        worker::prepare_digests(&app_state(&pool, None), &config)
            .await
            .unwrap();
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
        let link = format!("{ORIGIN}/my-work");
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
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_repeated_or_concurrent_digest_run_sends_no_second_digest() {
    with_isolated_pool("oc_notify", |pool| async move {
        let (port, received) = fake_smtp().await;
        let config = config(Some(port), None);
        let workspace = unique("notify-twice");
        let address = format!("{workspace}@northwind.example");
        assignee_with_work(&pool, &workspace, "priya", &address).await;

        let state = app_state(&pool, None);
        let (first, second) = tokio::join!(
            worker::prepare_digests(&state, &config),
            worker::prepare_digests(&state, &config)
        );
        first.unwrap();
        second.unwrap();
        worker::run_once(&state, &config).await.unwrap();
        deliver(&pool, &config, &workspace).await;
        worker::run_once(&state, &config).await.unwrap();

        assert_eq!(received_by(&received, &address).len(), 1);
        assert_eq!(deliveries(&pool, &workspace).await.len(), 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_collection_alert_for_incomplete_runs_notifies_operators_once() {
    with_isolated_pool("oc_notify", |pool| async move {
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
        // Scheduled collection raises one alert when a streak of incomplete runs reaches its
        // threshold (here the second incomplete run in a row), as `github_schedule_store::finish` does.
        let raise = |run: i64| {
            let pool = pool.clone();
            let workspace = workspace.clone();
            async move {
                sqlx::query(
                    "INSERT INTO collection_alerts (workspace_id, source, kind, run_id, incomplete_runs, reason)
                     VALUES ($1, 'github', 'consecutive_incomplete_runs', $2, 2, 'source_timeout')",
                )
                .bind(&workspace)
                .bind(run)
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

        worker::prepare_collection_alerts(&pool, &config)
            .await
            .unwrap();
        assert_eq!(alerts(pool.clone(), workspace.clone()).await, 0);

        raise(3).await;
        // Every poll after the alert finds nothing new: the alert is taken once.
        for _ in 0..3 {
            worker::prepare_collection_alerts(&pool, &config)
                .await
                .unwrap();
        }
        deliver(&pool, &config, &workspace).await;
        assert_eq!(alerts(pool.clone(), workspace.clone()).await, 1);
        assert_eq!(received_by(&received, &address).len(), 1);
        assert!(received_by(&received, "pat@northwind.example").is_empty());

        // A complete run ends the streak; the next streak raises a new alert and notifies again.
        raise(7).await;
        worker::prepare_collection_alerts(&pool, &config)
            .await
            .unwrap();
        assert_eq!(alerts(pool.clone(), workspace.clone()).await, 2);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_collection_alert_reaches_only_members_who_administer_the_workspace() {
    with_isolated_pool("oc_notify", |pool| async move {
        let (port, received) = fake_smtp().await;
        let config = config(Some(port), None);
        let workspace = unique("notify-administrators");
        let address = |member: &str| format!("{member}.{workspace}@northwind.example");
        for (member, preset) in [
            ("ada", "administrator"),
            ("mia", "compliance_manager"),
            ("omar", "control_owner"),
            ("cara", "contributor"),
        ] {
            self::member(
                &pool,
                &workspace,
                member,
                Role::Operator,
                Some(&address(member)),
            )
            .await;
            sqlx::query(
                "UPDATE workspace_members SET presets = ARRAY[$3::member_preset]
                 WHERE workspace_id = $1 AND member_id = $2",
            )
            .bind(&workspace)
            .bind(member)
            .bind(preset)
            .execute(&pool)
            .await
            .unwrap();
        }
        // The channel is set up before the alert is raised.
        worker::prepare_collection_alerts(&pool, &config)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO collection_alerts (workspace_id, source, kind, run_id, incomplete_runs, reason)
             VALUES ($1, 'github', 'consecutive_incomplete_runs', 3, 2, 'source_timeout')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        worker::prepare_collection_alerts(&pool, &config)
            .await
            .unwrap();
        deliver(&pool, &config, &workspace).await;
        let recipients: Vec<&str> = ["ada", "mia", "omar", "cara"]
            .into_iter()
            .filter(|member| !received_by(&received, &address(member)).is_empty())
            .collect();
        assert_eq!(recipients, ["ada"]);
    })
    .await;
}

fn fixture_groups() -> WorkGroups {
    let item = |title: &str, due_on: &str| {
        json!({
            "kind": "evidence_request", "primaryAction": "upload_evidence", "id": "41",
            "parentId": "7", "revision": 3, "checkId": CHECK_ID,
            "evidenceRevisionDigest": DIGEST, "title": title, "detail": EVIDENCE_TEXT,
            "dueOn": due_on, "waitingSince": null, "count": 1
        })
    };
    let group = |items: Vec<Value>| json!({ "total": items.len(), "records": items.len(), "items": items, "nextCursor": null });
    serde_json::from_value(json!({
        "overdue": group(vec![item("Backup restore test", "2026-11-28")]),
        "dueToday": group(vec![]),
        "dueSoon": group(vec![item("Access review", "2026-12-04")]),
        "upcoming": group(vec![]),
        "waiting": group(vec![]),
        "noDate": group(vec![]),
    }))
    .unwrap()
}

#[test]
fn no_message_contains_evidence_text_a_digest_or_a_credential() {
    let digest = Message::digest(
        DueWork::from_groups(fixture_groups(), Some(7)),
        Vec::new(),
        0,
    )
    .unwrap();
    let messages = [
        digest,
        Message::CollectionIncomplete {
            runs: 2,
            raised_at: Utc::now(),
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
        let (subject, body) = message.email(ORIGIN, "en");
        let stored = serde_json::to_string(message).unwrap();
        let webhook =
            String::from_utf8(message.webhook(ORIGIN, "northwind", 9, Some("priya"))).unwrap();
        let slack = String::from_utf8(message.slack(ORIGIN, "northwind")).unwrap();
        let teams = String::from_utf8(message.teams(ORIGIN, "northwind")).unwrap();
        for text in [subject, body, stored, webhook, slack, teams] {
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn delivery_log_and_test_send_are_operator_only_and_stay_in_their_workspace() {
    let pool = pool().await;
    let (url, captured) = webhook_receiver().await;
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
