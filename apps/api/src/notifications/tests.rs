use std::{
    future::Future,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{Extension, Router, http::StatusCode};
use chrono::{Days, NaiveDate, Utc};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{Notify, oneshot},
};

use super::{
    config::{self, Config, Smtp, SmtpSecurity, Webhook},
    message::{Message, SIGNATURE_HEADER, TIMESTAMP_HEADER, WEBHOOK_VERSION, sign, verify},
    worker,
};
use crate::{
    AppState,
    access::{AccessPolicy, Member, Role},
    control_register::{
        PAGE_SIZE, TODAY_UTC,
        tests::{ORIGIN, call, sign_in},
    },
    members,
    my_work::{DueWork, WorkGroups, tests::seed},
    oidc_provider::REQUEST_TIMEOUT,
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

/// Holds a message before the relay accepts it, until the test releases it.
struct Hold {
    reached: oneshot::Sender<String>,
    release: Arc<Notify>,
}

/// How the relay treats the first connection it accepts; later ones are always answered.
enum FirstSession {
    Answered,
    /// Accepted and never answered, like a relay that waits for a TLS handshake.
    Silent,
    Held(Hold),
}

/// An in-process SMTP server that accepts every message and keeps its raw text.
async fn fake_smtp() -> (u16, Arc<Mutex<Vec<String>>>) {
    smtp_server(FirstSession::Answered).await
}

async fn smtp_server(first: FirstSession) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = received.clone();
    tokio::spawn(async move {
        let mut first = Some(first);
        let mut silent = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            let hold = match first.take() {
                Some(FirstSession::Silent) => {
                    silent.push(stream);
                    continue;
                }
                Some(FirstSession::Held(hold)) => Some(hold),
                Some(FirstSession::Answered) | None => None,
            };
            let sink = sink.clone();
            tokio::spawn(async move {
                let _ = smtp_session(stream, sink, hold).await;
            });
        }
    });
    (port, received)
}

async fn smtp_session(
    stream: TcpStream,
    sink: Arc<Mutex<Vec<String>>>,
    mut hold: Option<Hold>,
) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    write.write_all(b"220 synthetic.example ESMTP\r\n").await?;
    let mut data: Option<String> = None;
    while let Some(line) = lines.next_line().await? {
        if let Some(message) = data.as_mut() {
            if line == "." {
                let message = data.take().unwrap_or_default();
                if let Some(Hold { reached, release }) = hold.take() {
                    let _ = reached.send(message.clone());
                    release.notified().await;
                }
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

/// A port with nothing listening on it.
async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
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

async fn queue_test_to(pool: &PgPool, config: &Config, workspace: &str, member: &str) {
    let operator = Member::new(
        workspace,
        member,
        Role::Operator,
        &open_compliance_core::capabilities::UNCHANGED_INTERNAL_MEMBER,
    );
    let mut tx = pool.begin().await.unwrap();
    worker::queue_test(&mut tx, config, &operator, &unique("test"))
        .await
        .unwrap();
    tx.commit().await.unwrap();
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn unreachable_smtp_is_logged_retried_a_bounded_number_of_times_and_the_app_keeps_working() {
    with_isolated_pool("oc_notify", |pool| async move {
        let mut config = config(Some(closed_port().await), None);
        config.retry_after = Duration::from_secs(3600);
        let workspace = unique("notify-down");
        assignee_with_work(&pool, &workspace, "priya", "priya@northwind.example").await;

        worker::prepare_digests(&app_state(&pool, None), &config)
            .await
            .unwrap();
        deliver(&pool, &config, &workspace).await;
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
        // The retry waits its turn; once it is due, the last attempt is made.
        sqlx::query(
            "UPDATE notification_deliveries SET next_attempt_at = statement_timestamp()
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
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
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_deactivated_member_receives_nothing() {
    with_isolated_pool("oc_notify", |pool| async move {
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
        worker::prepare_digests(&app_state(&pool, None), &config)
            .await
            .unwrap();
        // Deactivated after the digest was queued: it is suppressed, not sent.
        deactivate("leaving").await;
        deliver(&pool, &config, &workspace).await;

        assert!(received_by(&received, &gone).is_empty());
        assert!(received_by(&received, &leaving).is_empty());
        // The request of the member who left before the digest is every operator's to reassign, so
        // Olivia's digest lists it; she has no address to send it to.
        assert_eq!(
            deliveries(&pool, &workspace).await,
            vec![
                (
                    "work_digest".into(),
                    "email".into(),
                    "suppressed".into(),
                    1,
                    Some("member_inactive".into())
                ),
                (
                    "work_digest".into(),
                    "email".into(),
                    "suppressed".into(),
                    0,
                    Some("no_contact_address".into())
                )
            ]
        );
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
        let (subject, body) = message.email(ORIGIN);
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
    assert_eq!(defaults.digest_hour_utc, config::DEFAULT_DIGEST_HOUR_UTC);
    assert_eq!(defaults.max_attempts, config::DEFAULT_MAX_ATTEMPTS);
    assert_eq!(
        defaults.retry_after.as_secs(),
        u64::from(config::DEFAULT_RETRY_SECONDS)
    );

    let set = |key: &str| match key {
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
            chosen.digest_hour_utc,
            chosen.max_attempts,
            chosen.retry_after.as_secs(),
            chosen.due_soon_days
        ),
        (6, 5, 60, Some(2))
    );

    for (key, value) in [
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

    let readme = include_str!("../../../../docs/notifications.md");
    for key in config::SETTINGS {
        assert!(readme.contains(key), "{key} is not documented");
    }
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_relay_that_accepts_and_stays_silent_times_out_and_the_next_message_still_goes_out() {
    let pool = pool().await;
    let (port, received) = smtp_server(FirstSession::Silent).await;
    let mut config = config(Some(port), None);
    // The timed-out message waits for a later run rather than being retried in this one.
    config.retry_after = Duration::from_secs(3600);
    let workspace = unique("notify-silent");
    let priya = format!("{workspace}-priya@northwind.example");
    let dana = format!("{workspace}-dana@northwind.example");
    for (name, address) in [("priya", &priya), ("dana", &dana)] {
        member(&pool, &workspace, name, Role::Operator, Some(address)).await;
        queue_test_to(&pool, &config, &workspace, name).await;
    }

    let started = Instant::now();
    let run = tokio::time::timeout(REQUEST_TIMEOUT * 2, deliver(&pool, &config, &workspace)).await;
    assert!(run.is_ok(), "a silent relay held up the delivery run");
    assert!(started.elapsed() >= REQUEST_TIMEOUT);
    assert_eq!(
        deliveries(&pool, &workspace).await,
        vec![
            (
                "test".into(),
                "email".into(),
                "pending".into(),
                1,
                Some("timeout".into())
            ),
            ("test".into(), "email".into(), "sent".into(), 1, None),
        ]
    );
    assert!(received_by(&received, &priya).is_empty());
    assert_eq!(received_by(&received, &dana).len(), 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn two_workers_on_one_queue_send_each_message_once() {
    let pool = pool().await;
    let release = Arc::new(Notify::new());
    let (reached, held) = oneshot::channel();
    let (port, received) = smtp_server(FirstSession::Held(Hold {
        reached,
        release: release.clone(),
    }))
    .await;
    let config = Arc::new(config(Some(port), None));
    let workspace = unique("notify-workers");
    let names = ["priya", "dana", "lena"];
    let address = |name: &str| format!("{workspace}-{name}@northwind.example");
    for name in names {
        member(
            &pool,
            &workspace,
            name,
            Role::Operator,
            Some(&address(name)),
        )
        .await;
        queue_test_to(&pool, &config, &workspace, name).await;
    }

    // Worker A starts, and the relay holds the first message it sends.
    let worker_a = tokio::spawn({
        let (pool, config, workspace) = (pool.clone(), config.clone(), workspace.clone());
        async move {
            worker::deliver_due(&pool, &config, Some(&workspace))
                .await
                .unwrap()
        }
    });
    let held = held.await.unwrap();
    let held_member = names
        .into_iter()
        .find(|name| held.contains(&address(name)))
        .unwrap();
    // A slow relay keeps worker A busy past the lease: every lease A holds on a message it has
    // not started sending runs out.
    sqlx::query(
        "UPDATE notification_deliveries
         SET lease_expires_at = statement_timestamp() - interval '1 second'
         WHERE workspace_id = $1 AND status = 'pending' AND lease_expires_at IS NOT NULL
           AND recipient_member_id <> $2",
    )
    .bind(&workspace)
    .bind(held_member)
    .execute(&pool)
    .await
    .unwrap();
    // Worker B, another replica or the run that Send test starts, delivers what is due meanwhile.
    deliver(&pool, &config, &workspace).await;
    release.notify_one();
    worker_a.await.unwrap();

    for name in names {
        assert_eq!(received_by(&received, &address(name)).len(), 1, "{name}");
    }
    assert!(
        deliveries(&pool, &workspace)
            .await
            .iter()
            .all(|(_, _, status, attempts, _)| status == "sent" && *attempts == 1)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_webhook_message_for_a_member_deactivated_after_queueing_is_not_sent() {
    with_isolated_pool("oc_notify", |pool| async move {
        let (url, captured) = webhook_receiver().await;
        let config = config(None, Some(url));
        let workspace = unique("notify-hook-left");
        member(&pool, &workspace, "olivia", Role::Operator, None).await;
        assignee_with_work(&pool, &workspace, "leaving", "leaving@northwind.example").await;
        worker::prepare_digests(&app_state(&pool, None), &config)
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        members::store::deactivate(&mut tx, &workspace, "leaving", "olivia")
            .await
            .unwrap();
        tx.commit().await.unwrap();

        deliver(&pool, &config, &workspace).await;

        assert!(captured.lock().unwrap().is_empty());
        assert_eq!(
            deliveries(&pool, &workspace).await,
            vec![(
                "work_digest".into(),
                "webhook".into(),
                "suppressed".into(),
                1,
                Some("member_inactive".into())
            )]
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn collection_alerts_raised_before_a_channel_was_set_up_are_skipped_and_later_ones_delivered()
{
    with_isolated_pool("oc_notify", |pool| async move {
        let (port, received) = fake_smtp().await;
        let config = config(Some(port), None);
        let workspace = unique("notify-backlog");
        let address = format!("{workspace}@northwind.example");
        member(&pool, &workspace, "olivia", Role::Operator, Some(&address)).await;
        // The first run with email configured records when email was set up.
        worker::prepare_collection_alerts(&pool, &config)
            .await
            .unwrap();
        // One alert from before email was set up, then one raised now.
        for (run, raised_at) in [
            (
                3_i64,
                "(SELECT set_up_at - interval '1 day' FROM notification_channels WHERE channel = 'email')",
            ),
            (7, "statement_timestamp()"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO collection_alerts (workspace_id, source, kind, run_id, incomplete_runs, reason, raised_at)
                 VALUES ($1, 'github', 'consecutive_incomplete_runs', $2, 2, 'source_timeout', {raised_at})"
            )))
            .bind(&workspace)
            .bind(run)
            .execute(&pool)
            .await
            .unwrap();
        }

        worker::prepare_collection_alerts(&pool, &config)
            .await
            .unwrap();
        deliver(&pool, &config, &workspace).await;

        assert_eq!(
            deliveries(&pool, &workspace).await,
            vec![
                (
                    "collection_incomplete".into(),
                    "email".into(),
                    "suppressed".into(),
                    0,
                    Some("before_setup".into())
                ),
                (
                    "collection_incomplete".into(),
                    "email".into(),
                    "sent".into(),
                    1,
                    None
                ),
            ]
        );
        assert_eq!(received_by(&received, &address).len(), 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_log_filters_by_status_and_channel_health_reads_the_whole_log() {
    let pool = pool().await;
    let (port, _received) = fake_smtp().await;
    let config = config(Some(port), None);
    let workspace = unique("notify-filter");
    let address = format!("{workspace}@northwind.example");
    member(&pool, &workspace, "olivia", Role::Operator, Some(&address)).await;
    member(&pool, &workspace, "pat", Role::Operator, None).await;
    queue_test_to(&pool, &config, &workspace, "olivia").await;
    deliver(&pool, &config, &workspace).await;
    // A full page of newer messages that were never attempted pushes the sent one off the first page.
    for _ in 0..=PAGE_SIZE {
        queue_test_to(&pool, &config, &workspace, "pat").await;
    }

    let app = app(&pool, Some(config));
    let cookie = sign_in(&pool, &app, &workspace, "olivia", Role::Operator).await;
    let (status, body) = call(&app, NOTIFICATIONS, Some(&cookie), None).await;
    assert_eq!(status, StatusCode::OK);
    let first_page = body["deliveries"].as_array().unwrap();
    assert!(
        first_page
            .iter()
            .all(|delivery| delivery["status"] == "suppressed")
    );
    assert_eq!(body["channels"][0]["channel"], "email");
    assert_eq!(body["channels"][0]["health"], "connected");
    assert_eq!(body["channels"][0]["lastStatus"], "sent");
    assert_eq!(body["channels"][1]["channel"], "webhook");
    assert_eq!(body["channels"][1]["health"], "not_set_up");

    let (status, body) = call(
        &app,
        &format!("{NOTIFICATIONS}?status=sent"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["deliveries"].as_array().unwrap().len(), 1);
    assert_eq!(body["deliveries"][0]["status"], "sent");
    assert_eq!(body["nextAfter"], Value::Null);

    let (_, body) = call(
        &app,
        &format!("{NOTIFICATIONS}?status=suppressed"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(body["deliveries"].as_array().unwrap().len(), PAGE_SIZE);
    let after = body["nextAfter"].as_str().unwrap().to_owned();
    let (_, body) = call(
        &app,
        &format!("{NOTIFICATIONS}?status=suppressed&after={after}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(body["deliveries"].as_array().unwrap().len(), 1);
    assert_eq!(body["nextAfter"], Value::Null);

    for query in ["status=delivered", "status=", "colour=red"] {
        let (status, _) = call(
            &app,
            &format!("{NOTIFICATIONS}?{query}"),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
}
