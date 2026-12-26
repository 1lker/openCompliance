use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::Duration,
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::IntoResponse,
};
use chrono::Days;
use open_compliance_core::{
    installation_identity,
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    server_secret::{EncryptionSecret, Purpose},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use super::{
    NOTIFICATIONS, ORIGIN, config, deliver, deliveries, fake_smtp, member, pool, received_by,
    today, unique, with_isolated_pool,
};
use crate::{
    access::Role,
    control_register::tests::{call, sign_in},
    notifications::{
        destinations::{DestinationTestHooks, NotificationSeal, WEBHOOK_SECRET_PREFIX},
        message::{
            DELIVERY_HEADER, EVENT_HEADER, Message, SIGNATURE_HEADER, TIMESTAMP_HEADER, verify,
        },
        worker,
    },
};

const DESTINATIONS: &str = "/api/notifications/destinations";
const SLACK_MESSAGES: &str = "/api/notifications/slack-messages";
const BOT_TOKEN: &str = "xoxb-synthetic-bot-token";
const SETTINGS: &str = "/api/notifications/settings";
const DELIVERIES: &str = "/api/notifications/deliveries";

const SLACK_URL: &str = "https://hooks.slack.com/services/T01234567/B89ABCDEF/secretSlackToken99a2";
const TEAMS_URL: &str = "https://prod-01.westus.logic.azure.com/workflows/secret-workflow-id/triggers/manual/paths/invoke?api-version=2016-06-01&sig=SUPERSECRETSAS";
const CUSTOM_WEBHOOK_URL: &str =
    "https://alerts.northwind.example/hooks/catch/secret-path-token-7f8e?token=query-secret-value";

const SEAL_BYTES: [u8; 32] = [0x5a; 32];

fn public_dns_hooks(forward_to: Option<Url>) -> DestinationTestHooks {
    DestinationTestHooks {
        dns_lookup: Arc::new(|_host, port| {
            Box::pin(async move {
                Ok(vec![SocketAddr::new(
                    "93.184.216.34".parse().unwrap(),
                    port,
                )])
            })
        }),
        forward_to,
    }
}

fn fixed_dns_hooks(ip: &'static str, forward_to: Option<Url>) -> DestinationTestHooks {
    DestinationTestHooks {
        dns_lookup: Arc::new(move |_host, port| {
            Box::pin(async move { Ok(vec![SocketAddr::new(ip.parse().unwrap(), port)]) })
        }),
        forward_to,
    }
}

fn app_with_destinations(
    pool: &PgPool,
    cfg: Option<super::Config>,
    seal: Option<Arc<NotificationSeal>>,
    hooks: Option<DestinationTestHooks>,
) -> Router {
    let mut router = crate::app(super::app_state(pool, None), Path::new("unused"));
    if let Some(cfg) = cfg {
        router = router.layer(Extension(Arc::new(cfg)));
    }
    if let Some(seal) = seal {
        router = router.layer(Extension(seal));
    }
    if let Some(hooks) = hooks {
        router = router.layer(Extension(hooks));
    }
    router
}

async fn send_method(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method.clone()).uri(path);
    if method != Method::GET {
        builder = builder.header(header::ORIGIN, ORIGIN);
    }
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

async fn call_method(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = send_method(app, method, path, cookie, body).await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[derive(Clone)]
struct CapturedHttp {
    headers: HeaderMap,
    body: Vec<u8>,
}

async fn destination_receiver(
    status_code: Arc<AtomicU16>,
    redirect_to: Option<String>,
) -> (Url, Arc<Mutex<Vec<CapturedHttp>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/hook", listener.local_addr().unwrap())).unwrap();
    let captured: Arc<Mutex<Vec<CapturedHttp>>> = Arc::default();
    let sink = captured.clone();
    let router = Router::new().route(
        "/hook",
        axum::routing::post(move |headers: HeaderMap, body: axum::body::Bytes| {
            let sink = sink.clone();
            let status_code = status_code.clone();
            let redirect_to = redirect_to.clone();
            async move {
                sink.lock().unwrap().push(CapturedHttp {
                    headers,
                    body: body.to_vec(),
                });
                if let Some(location) = redirect_to {
                    return (
                        StatusCode::FOUND,
                        [(header::LOCATION, location)],
                        "redirected",
                    )
                        .into_response();
                }
                let code = StatusCode::from_u16(status_code.load(Ordering::SeqCst))
                    .unwrap_or(StatusCode::NO_CONTENT);
                (code, "remote body that must never be stored").into_response()
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (url, captured)
}

async fn wait_for_captured(captured: &Arc<Mutex<Vec<CapturedHttp>>>, expected: usize) {
    for _ in 0..80 {
        if captured.lock().unwrap().len() >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "timed out waiting for {expected} captured requests; got {}",
        captured.lock().unwrap().len()
    );
}

/// Calls a stand-in for the Slack Web API saw: the method and the body.
type SlackCalls = Arc<Mutex<Vec<(String, Value)>>>;

/// A stand-in for the Slack Web API with one person per case, each found by their address.
async fn slack_stand_in() -> (Url, SlackCalls) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/api/", listener.local_addr().unwrap())).unwrap();
    let calls = SlackCalls::default();
    let sink = calls.clone();
    let answer = move |method: String, headers: HeaderMap, body: axum::body::Bytes| {
        let sink = sink.clone();
        async move {
            assert_eq!(
                headers[header::AUTHORIZATION],
                format!("Bearer {BOT_TOKEN}")
            );
            let form: std::collections::HashMap<String, String> =
                url::form_urlencoded::parse(&body).into_owned().collect();
            let email = form.get("email").cloned().unwrap_or_default();
            let sent = serde_json::from_slice(&body).unwrap_or_else(|_| json!(email));
            sink.lock().unwrap().push((method.clone(), sent));
            let person = |id: &str, more: Value| {
                let mut user = json!({ "id": id, "team_id": "T1", "profile": { "email": email } });
                user.as_object_mut()
                    .unwrap()
                    .extend(more.as_object().unwrap().clone());
                json!({ "ok": true, "user": user })
            };
            let body = match method.as_str() {
                "auth.test" => {
                    json!({ "ok": true, "team_id": "T1", "team": "Northwind", "bot_id": "B1" })
                }
                "conversations.open" => json!({ "ok": true, "channel": { "id": "D1" } }),
                "chat.postMessage" => json!({ "ok": true, "ts": "1.1" }),
                _ if email.starts_with("found") => person("U1", json!({})),
                _ if email.starts_with("other") => person(
                    "U2",
                    json!({ "profile": { "email": "someone@else.example" } }),
                ),
                _ if email.starts_with("stranger") => person("U3", json!({ "is_stranger": true })),
                _ if email.starts_with("shared") => person("U4", json!({})),
                _ => json!({ "ok": false, "error": "users_not_found" }),
            };
            (
                [(
                    "x-oauth-scopes",
                    "chat:write,im:write,users:read,users:read.email,files:read",
                )],
                axum::Json(body),
            )
        }
    };
    let router = Router::new().route(
        "/api/{method}",
        axum::routing::post(
            move |axum::extract::Path(method): axum::extract::Path<String>,
                  headers: HeaderMap,
                  body: axum::body::Bytes| answer(method, headers, body),
        ),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, calls)
}

/// A direct Slack message goes only to the one person who certainly has the member's address, says
/// no more than the email, follows the member's own choice, and its token never leaves the server.
async fn direct_slack_messages_reach_only_a_certain_match(pool: &PgPool) {
    let (slack, calls) = slack_stand_in().await;
    let hooks = public_dns_hooks(Some(slack));
    let seal = Arc::new(NotificationSeal::derive(&SEAL_BYTES));
    let cfg = || config(None, None);
    let app = app_with_destinations(pool, Some(cfg()), Some(seal.clone()), Some(hooks.clone()));
    let workspace = unique("slack-direct");
    let ada = sign_in(pool, &app, &workspace, "ada", Role::Operator).await;
    for (name, address) in [
        ("found", Some("found@northwind.example")),
        ("quiet", Some("found-quiet@northwind.example")),
        ("missing", Some("missing@northwind.example")),
        ("other", Some("other@northwind.example")),
        ("stranger", Some("stranger@northwind.example")),
        ("shared-1", Some("shared@northwind.example")),
        ("shared-2", Some("Shared@northwind.example")),
        ("unknown", None),
    ] {
        member(pool, &workspace, name, Role::Operator, address).await;
    }

    let token = Some(json!({ "token": BOT_TOKEN }));
    let (status, saved) =
        call_method(&app, Method::PUT, SLACK_MESSAGES, Some(&ada), token.clone()).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["connection"]["teamName"], "Northwind");
    assert!(!saved["createAppUrl"].as_str().unwrap().contains('+'));
    assert_eq!(
        saved["connection"]["extraPermissions"],
        json!(["files:read"])
    );
    assert!(!saved.to_string().contains("xoxb"));
    let sealed: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_token FROM workspace_slack_messages WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(!sealed.windows(4).any(|part| part == b"xoxb"));
    // Another workspace sees nothing of it.
    let elsewhere = sign_in(pool, &app, &unique("slack-other"), "bob", Role::Operator).await;
    let (_, other) = call(&app, SLACK_MESSAGES, Some(&elsewhere), None).await;
    assert_eq!(other["connection"], Value::Null);

    // A member turns it off for themselves.
    let mine = "/api/me/notifications/preferences";
    let quiet = sign_in(pool, &app, &workspace, "quiet", Role::Operator).await;
    let choice = json!({ "categories": [
        { "category": "assignments", "choice": "immediate", "inApp": true, "slack": false }
    ], "digest": "daily" });
    let (status, _) = call_method(&app, Method::PUT, mine, Some(&quiet), Some(choice)).await;
    assert_eq!(status, StatusCode::OK);

    let mut tx = pool.begin().await.unwrap();
    for name in [
        "found", "quiet", "missing", "other", "stranger", "shared-1", "unknown",
    ] {
        notification_events::emit(
            &mut tx,
            NewNotificationEvent::new(
                &workspace,
                NotificationEventKind::Assignment,
                format!("assignment:{name}"),
                NotificationTarget::new("control", "1", "Quarterly <!channel> review", "/my-work"),
                RecipientScope::members([name]),
            ),
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    worker::prepare_only(&super::app_state(pool, None), &cfg())
        .await
        .unwrap();
    worker::deliver_due_with_hooks(pool, &cfg(), Some(&seal), Some(&workspace), Some(&hooks))
        .await
        .unwrap();
    let logged: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT recipient_member_id, status, failure FROM notification_deliveries
         WHERE workspace_id = $1 AND channel = 'slack_direct' ORDER BY recipient_member_id",
    )
    .bind(&workspace)
    .fetch_all(pool)
    .await
    .unwrap();
    let logged: Vec<(&str, &str, Option<&str>)> = logged
        .iter()
        .map(|(member, status, failure)| (member.as_str(), status.as_str(), failure.as_deref()))
        .collect();
    assert_eq!(
        logged,
        [
            ("found", "sent", None),
            ("missing", "suppressed", Some("slack_person_not_found")),
            ("other", "suppressed", Some("slack_person_unclear")),
            ("shared-1", "suppressed", Some("slack_person_unclear")),
            ("stranger", "suppressed", Some("slack_person_unclear")),
            ("unknown", "suppressed", Some("no_contact_address")),
        ]
    );
    let sent: Vec<Value> = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(method, _)| method == "chat.postMessage")
        .map(|(_, body)| body.clone())
        .collect();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["channel"], "D1");
    // Like the email, it says what the assignment asks, and says nothing twice.
    assert_eq!(
        sent[0]["blocks"][1]["text"]["text"],
        "You answer for this control and its evidence"
    );
    // A record's title cannot call a whole channel.
    assert!(!sent[0]["text"].as_str().unwrap().contains("<!channel>"));

    // A message already waiting for "quiet", who has Slack off, is not sent either.
    sqlx::query(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, recipient_member_id, dedupe_key, message)
         SELECT workspace_id, event, channel, 'quiet', 'waiting', message
         FROM notification_deliveries
         WHERE workspace_id = $1 AND channel = 'slack_direct' AND status = 'sent'",
    )
    .bind(&workspace)
    .execute(pool)
    .await
    .unwrap();
    // An alert from before the setup is not a backlog for Slack.
    sqlx::query(
        "INSERT INTO collection_alerts
             (workspace_id, source, kind, run_id, incomplete_runs, reason, raised_at)
         VALUES ($1, 'github', 'consecutive_incomplete_runs', 1, 2, 'source_timeout',
                 statement_timestamp() - interval '1 hour')",
    )
    .bind(&workspace)
    .execute(pool)
    .await
    .unwrap();
    let (port, _) = fake_smtp().await;
    worker::prepare_collection_alerts(pool, &config(Some(port), None))
        .await
        .unwrap();
    worker::deliver_due_with_hooks(pool, &cfg(), Some(&seal), Some(&workspace), Some(&hooks))
        .await
        .unwrap();
    for (member, event, reason) in [
        ("quiet", "assignment", "opted_out"),
        ("found", "collection_incomplete", "before_setup"),
    ] {
        let failure: Option<String> = sqlx::query_scalar(
            "SELECT failure FROM notification_deliveries
             WHERE workspace_id = $1 AND recipient_member_id = $2 AND channel = 'slack_direct'
               AND status = 'suppressed' AND (message->>'event' = $3 OR event = $3)",
        )
        .bind(&workspace)
        .bind(member)
        .bind(event)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(failure.as_deref(), Some(reason));
    }

    let missing = sign_in(pool, &app, &workspace, "missing", Role::Operator).await;
    let (_, told) = call(&app, mine, Some(&missing), None).await;
    assert_eq!(told["slackProblem"], "slack_person_not_found");

    let (status, removed) =
        call_method(&app, Method::DELETE, SLACK_MESSAGES, Some(&ada), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(removed["connection"], Value::Null);
}

/// A Slack that never answers holds up no email of the same workspace.
async fn silent_slack_holds_up_no_email(pool: &PgPool) {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hooks = public_dns_hooks(Some(
        Url::parse(&format!("http://{}/api/", silent.local_addr().unwrap())).unwrap(),
    ));
    let seal = NotificationSeal::derive(&SEAL_BYTES);
    let workspace = unique("slack-silent");
    let address = format!("{workspace}@northwind.example");
    member(pool, &workspace, "ada", Role::Operator, Some(&address)).await;
    let (slack, _) = slack_stand_in().await;
    let app = app_with_destinations(
        pool,
        None,
        Some(Arc::new(NotificationSeal::derive(&SEAL_BYTES))),
        Some(public_dns_hooks(Some(slack))),
    );
    let ada = sign_in(pool, &app, &workspace, "ada", Role::Operator).await;
    let token = Some(json!({ "token": BOT_TOKEN }));
    let (status, _) = call_method(&app, Method::PUT, SLACK_MESSAGES, Some(&ada), token).await;
    assert_eq!(status, StatusCode::OK);
    // The Slack message is first in the queue.
    for (key, channel) in [("a", "slack_direct"), ("b", "email")] {
        sqlx::query(
            "INSERT INTO notification_deliveries
                 (workspace_id, event, channel, recipient_member_id, dedupe_key, message)
             VALUES ($1, 'test', $2, 'ada', $3, '{\"event\":\"test\"}'::jsonb)",
        )
        .bind(&workspace)
        .bind(channel)
        .bind(key)
        .execute(pool)
        .await
        .unwrap();
    }
    let (port, received) = fake_smtp().await;
    let cfg = config(Some(port), None);
    let delivering = async {
        worker::deliver_due_with_hooks(pool, &cfg, Some(&seal), Some(&workspace), Some(&hooks))
            .await
            .unwrap()
    };
    let arrived = async {
        while received_by(&received, &address).is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        _ = delivering => panic!("the silent Slack answered before the email arrived"),
        () = arrived => {}
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn destination_crud_masking_one_time_secret_and_recovery_aad() {
    let pool = pool().await;
    let secret = EncryptionSecret::from_bytes(&SEAL_BYTES);
    let seal = Arc::new(NotificationSeal::from_secret(EncryptionSecret::from_bytes(
        &SEAL_BYTES,
    )));
    let app = app_with_destinations(
        &pool,
        None,
        Some(seal.clone()),
        Some(public_dns_hooks(None)),
    );
    let workspace = unique("dest-crud");
    let admin = sign_in(&pool, &app, &workspace, "ada", Role::Operator).await;

    // 1. Create Slack, Teams, and custom Webhook destinations.
    let (status, slack_created) = call_method(
        &app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "#sec-alerts",
            "kind": "slack",
            "url": SLACK_URL,
            "events": ["connector_health", "failed_checks", "connector_health"],
            "enabled": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{slack_created}");
    assert_eq!(slack_created["signingSecret"], Value::Null);
    assert_eq!(slack_created["destination"]["kind"], "slack");
    assert_eq!(
        slack_created["destination"]["targetHint"],
        "hooks.slack.com/…/99a2"
    );
    assert_eq!(slack_created["destination"]["hasSigningSecret"], false);
    assert_eq!(
        slack_created["destination"]["events"],
        json!(["failed_checks", "connector_health"])
    );
    let slack_id = slack_created["destination"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, teams_created) = call_method(
        &app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "Compliance channel",
            "kind": "teams",
            "url": TEAMS_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{teams_created}");
    assert_eq!(teams_created["signingSecret"], Value::Null);
    assert_eq!(
        teams_created["destination"]["targetHint"],
        "prod-01.westus.logic.azure.com/…"
    );
    let teams_id = teams_created["destination"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, webhook_created) = call_method(
        &app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "PagerDuty bridge",
            "kind": "webhook",
            "url": CUSTOM_WEBHOOK_URL,
            "events": ["connector_health", "auditor_follow_ups"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{webhook_created}");
    let initial_secret = webhook_created["signingSecret"]
        .as_str()
        .expect("webhook must return signingSecret once on create")
        .to_owned();
    assert!(initial_secret.starts_with(WEBHOOK_SECRET_PREFIX));
    assert!(initial_secret.len() >= 32);
    assert_eq!(webhook_created["destination"]["hasSigningSecret"], true);
    assert_eq!(
        webhook_created["destination"]["targetHint"],
        "alerts.northwind.example/…"
    );
    let webhook_created_text = serde_json::to_string(&webhook_created).unwrap();
    for forbidden in ["hooks", "secret-path-token-7f8e", "query-secret-value"] {
        assert!(
            !webhook_created_text.contains(forbidden),
            "POST /api/notifications/destinations leaked {forbidden}"
        );
    }
    let webhook_id = webhook_created["destination"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Verify sealed columns in Postgres match verify-recovery AAD format byte for byte.
    let webhook_id_num: i64 = webhook_id.parse().unwrap();
    let (sealed_url, sealed_secret): (Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT sealed_url, sealed_signing_secret FROM notification_destinations
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(webhook_id_num)
    .fetch_one(&pool)
    .await
    .unwrap();
    let expected_url_aad = format!("{workspace}\0dest\0{webhook_id_num}");
    let expected_sec_aad = format!("{workspace}\0whsec\0{webhook_id_num}");
    assert!(secret.can_open(
        Purpose::NotificationDestinationUrl,
        expected_url_aad.as_bytes(),
        &sealed_url,
    ));
    assert!(secret.can_open(
        Purpose::NotificationWebhookSecret,
        expected_sec_aad.as_bytes(),
        sealed_secret.as_deref().unwrap(),
    ));

    // 3. GET /api/notifications returns masked destinations and NEVER leaks secrets or raw URLs.
    let (status, listed) = call(&app, NOTIFICATIONS, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["encryptionConfigured"], true);
    assert_eq!(listed["destinations"].as_array().unwrap().len(), 3);
    let listed_text = serde_json::to_string(&listed).unwrap();
    for forbidden in [
        "T01234567",
        "B89ABCDEF",
        "secretSlackToken",
        "secret-workflow-id",
        "SUPERSECRETSAS",
        "hooks/catch",
        "secret-path-token-7f8e",
        "query-secret-value",
        initial_secret.as_str(),
    ] {
        assert!(
            !listed_text.contains(forbidden),
            "GET /api/notifications leaked {forbidden}"
        );
    }

    // 4. PATCH omitting url preserves sealed URL; PATCH with new url updates targetHint & sealed_url.
    let (status, updated) = call_method(
        &app,
        Method::PATCH,
        &format!("{DESTINATIONS}/{webhook_id}"),
        Some(&admin),
        Some(json!({
            "name": "Incident bridge",
            "enabled": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["destination"]["name"], "Incident bridge");
    assert_eq!(updated["destination"]["enabled"], false);
    assert_eq!(updated["destination"]["health"], "paused");
    assert_eq!(
        updated["destination"]["targetHint"],
        "alerts.northwind.example/…"
    );
    let sealed_url_after_no_url_patch: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_url FROM notification_destinations WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(webhook_id_num)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sealed_url_after_no_url_patch, sealed_url);

    let (status, url_updated) = call_method(
        &app,
        Method::PATCH,
        &format!("{DESTINATIONS}/{webhook_id}"),
        Some(&admin),
        Some(json!({
            "url": "https://alerts.northwind.example/v2/secret-patch-token-9a1b",
            "enabled": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{url_updated}");
    assert_eq!(
        url_updated["destination"]["targetHint"],
        "alerts.northwind.example/…"
    );
    let url_updated_text = serde_json::to_string(&url_updated).unwrap();
    assert!(!url_updated_text.contains("secret-patch-token-9a1b"));
    assert!(!url_updated_text.contains("/v2/"));
    let (status, listed_after_patch) = call(&app, NOTIFICATIONS, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK, "{listed_after_patch}");
    let listed_after_patch_text = serde_json::to_string(&listed_after_patch).unwrap();
    assert!(!listed_after_patch_text.contains("secret-patch-token-9a1b"));
    assert!(!listed_after_patch_text.contains("/v2/"));

    // 5. Rotate secret works on webhook only; refused on Slack and Teams.
    let (status, rotated) = call_method(
        &app,
        Method::POST,
        &format!("{DESTINATIONS}/{webhook_id}/rotate-secret"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let rotated_secret = rotated["signingSecret"].as_str().unwrap().to_owned();
    assert!(rotated_secret.starts_with(WEBHOOK_SECRET_PREFIX));
    assert_ne!(rotated_secret, initial_secret);

    for non_webhook in [&slack_id, &teams_id] {
        let (status, err) = call_method(
            &app,
            Method::POST,
            &format!("{DESTINATIONS}/{non_webhook}/rotate-secret"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{err}");
        assert_eq!(err["error"], "notification_destination_not_webhook");
    }

    // 6. Without encryption secret, writes that seal secrets return 409 encryption_not_configured.
    let no_seal_app = app_with_destinations(&pool, None, None, Some(public_dns_hooks(None)));
    let (status, listed_no_seal) = call(&no_seal_app, NOTIFICATIONS, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed_no_seal["encryptionConfigured"], false);
    let (status, err) = call_method(
        &no_seal_app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "No key",
            "kind": "webhook",
            "url": CUSTOM_WEBHOOK_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "encryption_not_configured");
    let (status, err) = call_method(
        &no_seal_app,
        Method::POST,
        &format!("{DESTINATIONS}/{webhook_id}/rotate-secret"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "encryption_not_configured");

    // 7. Delete destination removes row and logs audit event.
    let (status, deleted) = call_method(
        &app,
        Method::DELETE,
        &format!("{DESTINATIONS}/{teams_id}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["removedId"], teams_id);

    let audit_kinds: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM access_events WHERE workspace_id = $1 ORDER BY id")
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap();
    for expected in [
        "notification_destination_created",
        "notification_destination_updated",
        "notification_destination_secret_rotated",
        "notification_destination_removed",
    ] {
        assert!(
            audit_kinds.iter().any(|kind| kind == expected),
            "missing audit event {expected} in {audit_kinds:?}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn ssrf_guard_blocks_private_metadata_and_retired_urls_at_save_and_at_send() {
    let pool = pool().await;
    let seal = Arc::new(NotificationSeal::derive(&SEAL_BYTES));
    // Real production net_guard path (no test hooks) for save-time refusals.
    let prod_app = app_with_destinations(&pool, None, Some(seal.clone()), None);
    let workspace = unique("dest-ssrf");
    let admin = sign_in(&pool, &prod_app, &workspace, "ada", Role::Operator).await;

    for (kind, bad_url, expected_error) in [
        (
            "webhook",
            "http://alerts.example.com/hook",
            "invalid_endpoint_url",
        ),
        ("webhook", "https://127.0.0.1/hook", "invalid_endpoint_url"),
        ("webhook", "https://10.0.0.1/hook", "invalid_endpoint_url"),
        (
            "webhook",
            "https://169.254.169.254/latest/meta-data/",
            "invalid_endpoint_url",
        ),
        ("webhook", "https://100.64.0.1/hook", "invalid_endpoint_url"),
        ("webhook", "https://[::1]/hook", "invalid_endpoint_url"),
        ("webhook", "https://[fc00::1]/hook", "invalid_endpoint_url"),
        (
            "webhook",
            "https://[::ffff:169.254.169.254]/hook",
            "invalid_endpoint_url",
        ),
        (
            "webhook",
            "https://alerts.local/hook",
            "invalid_endpoint_url",
        ),
        (
            "webhook",
            "https://user:pass@alerts.example.com/hook",
            "invalid_endpoint_url",
        ),
        (
            "slack",
            "https://evil.example.com/services/T/B/S",
            "invalid_endpoint_url",
        ),
        (
            "teams",
            "https://acme.webhook.office.com/webhookb2/abc",
            "retired_teams_webhook",
        ),
        (
            "teams",
            "https://evil.example.com/workflows/abc",
            "invalid_endpoint_url",
        ),
    ] {
        let (status, err) = call_method(
            &prod_app,
            Method::POST,
            DESTINATIONS,
            Some(&admin),
            Some(json!({
                "name": "Bad target",
                "kind": kind,
                "url": bad_url,
                "events": ["connector_health"],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{kind} {bad_url}: {err}");
        assert_eq!(err["error"], expected_error, "{kind} {bad_url}: {err}");
    }

    // Save-time DNS resolution returning a metadata/private IP is also refused.
    let bad_dns_app = app_with_destinations(
        &pool,
        None,
        Some(seal.clone()),
        Some(fixed_dns_hooks("169.254.169.254", None)),
    );
    let (status, err) = call_method(
        &bad_dns_app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "Rebinding at save",
            "kind": "webhook",
            "url": CUSTOM_WEBHOOK_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "invalid_endpoint_url");

    // Send-time DNS rebinding: saved while resolving to a public IP, then rebinds to metadata IP
    // at delivery time -> suppressed with blocked_destination and 0 requests delivered.
    let status_code = Arc::new(AtomicU16::new(204));
    let (receiver_url, captured) = destination_receiver(status_code, None).await;
    let save_app = app_with_destinations(
        &pool,
        None,
        Some(seal.clone()),
        Some(public_dns_hooks(Some(receiver_url.clone()))),
    );
    let (status, created) = call_method(
        &save_app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "Rebind hook",
            "kind": "webhook",
            "url": CUSTOM_WEBHOOK_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let dest_id: i64 = created["destination"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Queue a test delivery directly and deliver under rebound DNS pointing at 169.254.169.254.
    sqlx::query(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, destination_id, destination_name_snapshot,
              dedupe_key, message, status)
         VALUES ($1, 'test', 'webhook', $2, 'Rebind hook', $3, '{\"event\":\"test\"}'::jsonb, 'pending')",
    )
    .bind(&workspace)
    .bind(dest_id)
    .bind(unique("rebind"))
    .execute(&pool)
    .await
    .unwrap();

    let cfg = config(None, None);
    let rebound_hooks = fixed_dns_hooks("169.254.169.254", Some(receiver_url));
    let attempted = worker::deliver_due_with_hooks(
        &pool,
        &cfg,
        Some(&seal),
        Some(&workspace),
        Some(&rebound_hooks),
    )
    .await
    .unwrap();
    assert_eq!(attempted, 1);
    assert!(captured.lock().unwrap().is_empty());
    assert_eq!(
        deliveries(&pool, &workspace).await,
        vec![(
            "test".into(),
            "webhook".into(),
            "suppressed".into(),
            1,
            Some("blocked_destination".into()),
        )]
    );

    // Send-time refusal on real production path (no test hooks) when a sealed DB URL is private.
    let sealed_private = seal
        .seal_url(
            &workspace,
            dest_id,
            "https://169.254.169.254/latest/meta-data/",
        )
        .unwrap();
    sqlx::query(
        "UPDATE notification_destinations SET sealed_url = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(dest_id)
    .bind(&sealed_private)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, destination_id, destination_name_snapshot,
              dedupe_key, message, status)
         VALUES ($1, 'test', 'webhook', $2, 'Rebind hook', $3, '{\"event\":\"test\"}'::jsonb, 'pending')",
    )
    .bind(&workspace)
    .bind(dest_id)
    .bind(unique("direct-private"))
    .execute(&pool)
    .await
    .unwrap();
    let attempted = worker::deliver_due_with_seal(&pool, &cfg, Some(&seal), Some(&workspace))
        .await
        .unwrap();
    assert_eq!(attempted, 1);
    let last = deliveries(&pool, &workspace).await.pop().unwrap();
    assert_eq!(last.2, "suppressed");
    assert_eq!(last.4.as_deref(), Some("blocked_destination"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn slack_teams_webhook_test_delivery_signature_rotation_and_redirect_refusal() {
    let pool = pool().await;
    with_isolated_pool("oc_slack_direct", |pool| async move {
        direct_slack_messages_reach_only_a_certain_match(&pool).await;
    })
    .await;
    silent_slack_holds_up_no_email(&pool).await;
    let seal = Arc::new(NotificationSeal::derive(&SEAL_BYTES));
    let status_code = Arc::new(AtomicU16::new(204));
    let (receiver_url, captured) = destination_receiver(status_code.clone(), None).await;
    let app = app_with_destinations(
        &pool,
        Some(config(None, None)),
        Some(seal.clone()),
        Some(public_dns_hooks(Some(receiver_url))),
    );
    let workspace = unique("dest-send");
    let admin = sign_in(&pool, &app, &workspace, "ada", Role::Operator).await;

    let (_, slack_res) = call_method(
        &app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "#alerts",
            "kind": "slack",
            "url": SLACK_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    let slack_id = slack_res["destination"]["id"].as_str().unwrap().to_owned();

    let (_, teams_res) = call_method(
        &app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "Teams Compliance",
            "kind": "teams",
            "url": TEAMS_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    let teams_id = teams_res["destination"]["id"].as_str().unwrap().to_owned();

    let (_, hook_res) = call_method(
        &app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "Signed Webhook",
            "kind": "webhook",
            "url": CUSTOM_WEBHOOK_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    let hook_id = hook_res["destination"]["id"].as_str().unwrap().to_owned();
    let secret_v1 = hook_res["signingSecret"].as_str().unwrap().to_owned();

    // Send test to Slack.
    let (status, slack_test) = call_method(
        &app,
        Method::POST,
        &format!("{DESTINATIONS}/{slack_id}/test"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{slack_test}");
    wait_for_captured(&captured, 1).await;
    let slack_req = captured.lock().unwrap()[0].clone();
    assert!(slack_req.headers.get(SIGNATURE_HEADER).is_none());
    let slack_body: Value = serde_json::from_slice(&slack_req.body).unwrap();
    assert!(
        slack_body["text"]
            .as_str()
            .unwrap()
            .contains("test message")
    );
    assert_eq!(slack_body["blocks"][0]["type"], "header");
    assert_eq!(slack_body["blocks"][1]["type"], "section");
    assert_eq!(slack_body["blocks"][2]["type"], "context");

    // Send test to Teams.
    let (status, teams_test) = call_method(
        &app,
        Method::POST,
        &format!("{DESTINATIONS}/{teams_id}/test"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{teams_test}");
    wait_for_captured(&captured, 2).await;
    let teams_req = captured.lock().unwrap()[1].clone();
    let teams_body: Value = serde_json::from_slice(&teams_req.body).unwrap();
    assert_eq!(teams_body["type"], "message");
    assert_eq!(
        teams_body["attachments"][0]["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    assert_eq!(teams_body["attachments"][0]["content"]["version"], "1.4");
    assert_eq!(
        teams_body["attachments"][0]["content"]["actions"][0]["type"],
        "Action.OpenUrl"
    );

    // Send test to custom webhook and verify HMAC-SHA256 signature & additive headers.
    let (status, hook_test) = call_method(
        &app,
        Method::POST,
        &format!("{DESTINATIONS}/{hook_id}/test"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{hook_test}");
    let hook_delivery_id = hook_test["delivery"]["id"].as_i64().unwrap();
    wait_for_captured(&captured, 3).await;
    let hook_req = captured.lock().unwrap()[2].clone();
    let ts: i64 = hook_req.headers[TIMESTAMP_HEADER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let sig = hook_req.headers[SIGNATURE_HEADER].to_str().unwrap();
    assert_eq!(
        hook_req.headers[DELIVERY_HEADER].to_str().unwrap(),
        hook_delivery_id.to_string()
    );
    assert_eq!(hook_req.headers[EVENT_HEADER].to_str().unwrap(), "test");
    assert!(verify(secret_v1.as_bytes(), ts, &hook_req.body, sig));

    // Rotate secret (Decision 7: immediate cutover) -> next delivery verifies only with v2.
    let (status, rotated) = call_method(
        &app,
        Method::POST,
        &format!("{DESTINATIONS}/{hook_id}/rotate-secret"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let secret_v2 = rotated["signingSecret"].as_str().unwrap().to_owned();
    let (status, hook_test) = call_method(
        &app,
        Method::POST,
        &format!("{DESTINATIONS}/{hook_id}/test"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let hook_delivery_id = hook_test["delivery"]["id"].as_i64().unwrap();
    wait_for_captured(&captured, 4).await;
    let hook_req_v2 = captured.lock().unwrap()[3].clone();
    let ts2: i64 = hook_req_v2.headers[TIMESTAMP_HEADER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let sig2 = hook_req_v2.headers[SIGNATURE_HEADER].to_str().unwrap();
    assert!(verify(secret_v2.as_bytes(), ts2, &hook_req_v2.body, sig2));
    assert!(
        !verify(secret_v1.as_bytes(), ts2, &hook_req_v2.body, sig2),
        "old secret must stop signing immediately on rotation"
    );

    // Confirm HTTP status is recorded on delivery detail and remote response body is never stored.
    let mut sent_seen = false;
    for _ in 0..40 {
        let (_, detail) = call(
            &app,
            &format!("{DELIVERIES}/{hook_delivery_id}"),
            Some(&admin),
            None,
        )
        .await;
        if detail["delivery"]["status"] == "sent" {
            assert_eq!(detail["delivery"]["httpStatus"], 204);
            assert_eq!(detail["delivery"]["destinationId"], hook_id);
            assert_eq!(detail["delivery"]["destinationName"], "Signed Webhook");
            assert!(
                !serde_json::to_string(&detail)
                    .unwrap()
                    .contains("remote body")
            );
            sent_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(sent_seen, "webhook test delivery should reach sent state");
    // The task that sent it looks once more for waiting deliveries, and must not take the next one.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 302 redirect to loopback is never followed.
    let target_hit = Arc::new(AtomicBool::new(false));
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let hit_flag = target_hit.clone();
    tokio::spawn(async move {
        let r = Router::new().route(
            "/secret",
            axum::routing::any(move || {
                let hit_flag = hit_flag.clone();
                async move {
                    hit_flag.store(true, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let _ = axum::serve(target_listener, r).await;
    });
    let (redir_url, _) = destination_receiver(
        Arc::new(AtomicU16::new(302)),
        Some(format!("http://{target_addr}/secret")),
    )
    .await;
    let redir_hooks = public_dns_hooks(Some(redir_url));
    let mut cfg = config(None, None);
    cfg.max_attempts = 1;
    let hook_id_num: i64 = hook_id.parse().unwrap();
    let redir_delivery_id: i64 = sqlx::query_scalar(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, destination_id, destination_name_snapshot,
              dedupe_key, message, status)
         VALUES ($1, 'test', 'webhook', $2, 'Signed Webhook', $3, '{\"event\":\"test\"}'::jsonb, 'pending')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(hook_id_num)
    .bind(unique("redir"))
    .fetch_one(&pool)
    .await
    .unwrap();
    worker::deliver_due_with_hooks(
        &pool,
        &cfg,
        Some(&seal),
        Some(&workspace),
        Some(&redir_hooks),
    )
    .await
    .unwrap();
    assert!(
        !target_hit.load(Ordering::SeqCst),
        "302 redirect target must never be contacted"
    );
    let (_, detail) = call(
        &app,
        &format!("{DELIVERIES}/{redir_delivery_id}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(detail["delivery"]["status"], "failed");
    assert_eq!(detail["delivery"]["failure"], "rejected");
    assert_eq!(detail["delivery"]["httpStatus"], 302);

    // A message stored before names were kept off shared channels goes out without them.
    let (receiver_url, captured) = destination_receiver(status_code, None).await;
    sqlx::query(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, destination_id, destination_name_snapshot,
              dedupe_key, message, status)
         VALUES ($1, 'work_digest', 'webhook', $2, 'Signed Webhook', $3, $4, 'pending')",
    )
    .bind(&workspace)
    .bind(hook_id_num)
    .bind(unique("stored-names"))
    .bind(json!({
        "event": "work_digest",
        "lines": [
            { "title": "Lee Leaver", "dueOn": "2026-12-01", "overdue": true },
            { "title": "Noor New", "dueOn": "2026-12-01", "overdue": true, "leaver": false, "newHire": true },
        ],
        "more": 0,
        "updates": [
            { "text": "Offboarding is overdue for Lee Leaver: GitHub", "linkPath": "/people" },
            { "text": "A new hire step is overdue for Noor New: Background screening", "linkPath": "/people" },
        ],
    }))
    .execute(&pool)
    .await
    .unwrap();
    worker::deliver_due_with_hooks(
        &pool,
        &cfg,
        Some(&seal),
        Some(&workspace),
        Some(&public_dns_hooks(Some(receiver_url))),
    )
    .await
    .unwrap();
    wait_for_captured(&captured, 1).await;
    let stored: Value = serde_json::from_slice(&captured.lock().unwrap()[0].body).unwrap();
    assert_eq!(
        stored["items"],
        json!([
            { "title": "Overdue item", "dueOn": "2026-12-01", "overdue": true },
            { "title": "A new hire step is overdue", "dueOn": "2026-12-01", "overdue": true },
        ])
    );
    assert_eq!(stored["updates"][0]["text"], "Offboarding is overdue");
    assert_eq!(stored["updates"][1]["text"], "A new hire step is overdue");
}

/// Adds a webhook destination at `host` and `count` messages for it that are due now.
async fn queue_test_messages(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    session: &str,
    host: &str,
    count: i64,
) {
    let (status, created) = call_method(
        app,
        Method::POST,
        DESTINATIONS,
        Some(session),
        Some(json!({
            "name": host,
            "kind": "webhook",
            "url": format!("https://{host}/hook"),
            "events": ["connector_health"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let destination = created["destination"]["id"].as_str().unwrap();
    sqlx::query(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, destination_id, destination_name_snapshot,
              dedupe_key, message, status)
         SELECT $1, 'test', 'webhook', $2, $3, $3 || number, '{\"event\":\"test\"}'::jsonb, 'pending'
         FROM generate_series(1, $4::bigint) number",
    )
    .bind(workspace)
    .bind(destination.parse::<i64>().unwrap())
    .bind(host)
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn workspace_defaults_apply_to_digests_and_paused_installation_halts_worker() {
    with_isolated_pool("oc_dest_settings", |pool| async move {
        let (smtp_port, received) = fake_smtp().await;
        let mut cfg = config(Some(smtp_port), None);
        // Server default due_soon_days is None (overdue-only), digest_hour_utc is 23.
        cfg.due_soon_days = None;
        cfg.digest_hour_utc = 23;
        let seal = Arc::new(NotificationSeal::derive(&SEAL_BYTES));
        let app = app_with_destinations(&pool, Some(config(Some(smtp_port), None)), Some(seal.clone()), Some(public_dns_hooks(None)));
        let workspace = unique("ws-defaults");
        let address = format!("{workspace}@northwind.example");
        member(&pool, &workspace, "priya", Role::Operator, Some(&address)).await;
        let admin = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;

        // Invalid workspace defaults are rejected with 400.
        for bad in [
            json!({ "digestHourUtc": 24, "weeklyDigestDay": 1, "dueSoonDays": 7 }),
            json!({ "digestHourUtc": 7, "weeklyDigestDay": 0, "dueSoonDays": 7 }),
            json!({ "digestHourUtc": 7, "weeklyDigestDay": 8, "dueSoonDays": 7 }),
            json!({ "digestHourUtc": 7, "weeklyDigestDay": 1, "dueSoonDays": 0 }),
        ] {
            let (status, _) = call_method(&app, Method::PUT, SETTINGS, Some(&admin), Some(bad)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        // Save workspace defaults: digest_hour_utc = 0 (due now), weekly_digest_day = 3, due_soon_days = 5.
        let (status, saved) = call_method(
            &app,
            Method::PUT,
            SETTINGS,
            Some(&admin),
            Some(json!({ "digestHourUtc": 0, "weeklyDigestDay": 3, "dueSoonDays": 5 })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["settings"]["digestHourUtc"], 0);
        assert_eq!(saved["settings"]["weeklyDigestDay"], 3);
        assert_eq!(saved["settings"]["dueSoonDays"], 5);
        assert_eq!(saved["settings"]["maxAttempts"], 2);

        // Seed work due in 4 days (would be skipped by server due_soon_days = None, included by workspace = 5).
        let day = today(&pool).await;
        let control = crate::my_work::tests::seed::control(
            &pool,
            &workspace,
            "priya",
            "Quarterly key rotation",
            day.checked_add_days(Days::new(400)).unwrap(),
        )
        .await;
        crate::my_work::tests::seed::evidence_request(
            &pool,
            &workspace,
            control,
            "priya",
            "Attach rotation log",
            day.checked_add_days(Days::new(4)).unwrap(),
        )
        .await;

        worker::prepare_digests(&super::app_state(&pool, None), &cfg)
            .await
            .unwrap();
        deliver(&pool, &cfg, &workspace).await;
        let msgs = received_by(&received, &address);
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].contains("Quarterly key rotation"));

        // A policy invitation queued while the workspace is suspended stays due, and leaves once
        // the workspace is resumed.
        let post = async |path: &str, mut body: Value| {
            body["workspaceId"] = json!(workspace);
            body["memberId"] = json!("priya");
            let (status, created) = call(&app, path, Some(&admin), Some(body)).await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            created
        };
        let policies = "/api/program/policies";
        let draft = json!({ "requestId": "create", "title": "Remote work", "content": "Lock your screen." });
        let policy = post(policies, draft).await["revision"]["policyId"]
            .as_str()
            .unwrap()
            .to_owned();
        post(
            &format!("{policies}/{policy}/revisions/1/review"),
            json!({ "requestId": "review", "decision": "approved", "reason": "Approved.", "singleOperator": true }),
        )
        .await;
        post(
            &format!("{policies}/{policy}/revisions/1/publish"),
            json!({ "requestId": "publish" }),
        )
        .await;
        let guest = "guest@northwind.example";
        let person = post(
            "/api/program/policy-audience/people",
            json!({ "requestId": "person", "displayName": "Guest Example", "email": guest }),
        )
        .await["person"]["id"]
            .clone();
        post(
            &format!("{policies}/{policy}/distribution/rounds"),
            json!({ "requestId": "round", "trigger": "initial", "personIds": [person], "dueDays": 14 }),
        )
        .await;
        for (suspended, invitations) in [(true, 0), (false, 1)] {
            sqlx::query(
                "UPDATE workspace_lifecycle SET suspended_at = CASE WHEN $2 THEN now() END
                 WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .bind(suspended)
            .execute(&pool)
            .await
            .unwrap();
            worker::run_once(&super::app_state(&pool, None), &cfg)
                .await
                .unwrap();
            assert_eq!(
                received_by(&received, guest).len(),
                invitations,
                "suspended={suspended}"
            );
        }

        // A destination that does not answer holds up its own workspace only: the address of the
        // first one here is found once the second workspace's message is under way.
        let other = unique("ws-other");
        member(&pool, &other, "priya", Role::Operator, None).await;
        let neighbour = sign_in(&pool, &app, &other, "priya", Role::Operator).await;
        for (workspace, session, host) in [
            (&workspace, &admin, "slow.northwind.example"),
            (&other, &neighbour, "quick.northwind.example"),
        ] {
            queue_test_messages(&pool, &app, workspace, session, host, 1).await;
        }
        let (receiver, _) = destination_receiver(Arc::new(AtomicU16::new(204)), None).await;
        let under_way = Arc::new(tokio::sync::Notify::new());
        let hooks = DestinationTestHooks {
            dns_lookup: Arc::new(move |host, port| {
                let under_way = under_way.clone();
                Box::pin(async move {
                    if host.starts_with("slow") {
                        under_way.notified().await;
                    } else {
                        under_way.notify_one();
                    }
                    Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), port)])
                })
            }),
            forward_to: Some(receiver),
        };
        let attempted = tokio::time::timeout(
            Duration::from_secs(20),
            worker::deliver_due_with_hooks(&pool, &cfg, Some(&seal), None, Some(&hooks)),
        )
        .await
        .expect("both workspaces are served at once")
        .unwrap();
        assert_eq!(attempted, 2);
        for workspace in [&workspace, &other] {
            let last = deliveries(&pool, workspace).await.pop().unwrap();
            assert_eq!((last.2.as_str(), last.3), ("sent", 1), "{workspace}");
        }

        // Destinations that answer late take every turn once, then the quick one gets one of the
        // next although its message is the newest. Those start together, so their order is chance.
        let mut late = Vec::new();
        for number in 0..4 {
            let workspace = unique("ws-late");
            member(&pool, &workspace, "priya", Role::Operator, None).await;
            let session = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
            late.push((workspace, session, format!("late{number}.northwind.example")));
        }
        for (workspace, session, host) in &late {
            queue_test_messages(&pool, &app, workspace, session, host, 2).await;
        }
        queue_test_messages(&pool, &app, &other, &neighbour, "prompt.northwind.example", 1).await;
        let (receiver, _) = destination_receiver(Arc::new(AtomicU16::new(204)), None).await;
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hosts = asked.clone();
        let hooks = DestinationTestHooks {
            dns_lookup: Arc::new(move |host, port| {
                hosts.lock().unwrap().push(host.to_owned());
                let is_late = host.starts_with("late");
                Box::pin(async move {
                    if is_late {
                        tokio::time::sleep(Duration::from_millis(1_200)).await;
                    }
                    Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), port)])
                })
            }),
            forward_to: Some(receiver),
        };
        let attempted =
            worker::deliver_due_with_hooks(&pool, &cfg, Some(&seal), None, Some(&hooks))
                .await
                .unwrap();
        assert_eq!(attempted, 9);
        let asked = asked.lock().unwrap().clone();
        assert!(
            asked[4..8].contains(&"prompt.northwind.example".to_owned()),
            "{asked:?}"
        );

        // Pause installation -> worker halts and post_collecting routes return 409 collection_paused.
        let (_, created) = call_method(
            &app,
            Method::POST,
            DESTINATIONS,
            Some(&admin),
            Some(json!({
                "name": "#paused",
                "kind": "slack",
                "url": SLACK_URL,
                "events": ["connector_health", "due_reminders"],
            })),
        )
        .await;
        let dest_id = created["destination"]["id"].as_str().unwrap().to_owned();
        let dest_id_num: i64 = dest_id.parse().unwrap();

        // An overdue leaver or new hire is named in the email to the person responsible, never on
        // a shared channel.
        let mut tx = pool.begin().await.unwrap();
        for (kind, key, target, title) in [
            (
                NotificationEventKind::OffboardingOverdue,
                "offboarding-overdue:1:access",
                "offboarding",
                "Lee Leaver",
            ),
            (
                NotificationEventKind::NewHireOverdue,
                "new-hire-overdue:1:screening",
                "new_hire",
                "Noor New: Background screening",
            ),
        ] {
            notification_events::emit(
                &mut tx,
                NewNotificationEvent::new(
                    &workspace,
                    kind,
                    key,
                    NotificationTarget::new(target, "1", title, "/people"),
                    RecipientScope::members(["priya"]),
                ),
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
        worker::run_once(&super::app_state(&pool, None), &cfg)
            .await
            .unwrap();
        let sent: Vec<(String, String)> = sqlx::query_as(
            "SELECT channel, message->>'headline' FROM notification_deliveries
             WHERE workspace_id = $1 AND event IN ('offboarding_overdue', 'new_hire_overdue')
             ORDER BY channel, event DESC",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            sent,
            [
                ("email", "Offboarding is overdue for Lee Leaver"),
                (
                    "email",
                    "A new hire step is overdue for Noor New: Background screening",
                ),
                ("slack", "Offboarding is overdue"),
                ("slack", "A new hire step is overdue"),
            ]
            .map(|(channel, headline)| (channel.to_owned(), headline.to_owned()))
        );

        let failed_paused_id: i64 = sqlx::query_scalar(
            "INSERT INTO notification_deliveries
                 (workspace_id, event, channel, destination_id, destination_name_snapshot,
                  dedupe_key, message, status, failure, finished_at)
             VALUES ($1, 'test', 'slack', $2, '#paused', $3, '{\"event\":\"test\"}'::jsonb,
                     'failed', 'rejected', statement_timestamp())
             RETURNING id",
        )
        .bind(&workspace)
        .bind(dest_id_num)
        .bind(unique("paused-failed"))
        .fetch_one(&pool)
        .await
        .unwrap();
        installation_identity::reconcile_on_startup(&pool, ORIGIN)
            .await
            .unwrap();
        installation_identity::reconcile_on_startup(&pool, "https://other-origin.example")
            .await
            .unwrap();
        assert!(installation_identity::is_paused(&pool).await.unwrap());

        let (status, err) = call_method(
            &app,
            Method::POST,
            &format!("{DESTINATIONS}/{dest_id}/test"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{err}");
        assert_eq!(err["error"], "collection_paused");

        let (status, err) = call_method(
            &app,
            Method::POST,
            &format!("{DELIVERIES}/{failed_paused_id}/retry"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{err}");
        assert_eq!(err["error"], "collection_paused");

        // Even with a pending delivery row, worker sends nothing while paused.
        sqlx::query(
            "INSERT INTO notification_deliveries
                 (workspace_id, event, channel, destination_id, destination_name_snapshot,
                  dedupe_key, message, status)
             VALUES ($1, 'test', 'slack', $2, '#paused', $3, '{\"event\":\"test\"}'::jsonb, 'pending')",
        )
        .bind(&workspace)
        .bind(dest_id_num)
        .bind(unique("paused"))
        .execute(&pool)
        .await
        .unwrap();
        let attempted =
            worker::deliver_due_with_seal(&pool, &cfg, Some(&seal), Some(&workspace))
                .await
                .unwrap();
        assert_eq!(attempted, 0);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn non_administrators_are_refused_and_cross_workspace_ids_return_identical_404() {
    let pool = pool().await;
    let seal = Arc::new(NotificationSeal::derive(&SEAL_BYTES));
    let app = app_with_destinations(&pool, None, Some(seal), Some(public_dns_hooks(None)));
    let ws_a = unique("dest-rbac-a");
    let ws_b = unique("dest-rbac-b");
    let admin_a = sign_in(&pool, &app, &ws_a, "ada", Role::Operator).await;
    let admin_b = sign_in(&pool, &app, &ws_b, "bob", Role::Operator).await;

    let (_, created) = call_method(
        &app,
        Method::POST,
        DESTINATIONS,
        Some(&admin_a),
        Some(json!({
            "name": "WS A Hook",
            "kind": "webhook",
            "url": CUSTOM_WEBHOOK_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    let dest_id = created["destination"]["id"].as_str().unwrap().to_owned();
    let dest_id_num: i64 = dest_id.parse().unwrap();
    let delivery_id: i64 = sqlx::query_scalar(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, destination_id, destination_name_snapshot,
              dedupe_key, message, status, failure, finished_at)
         VALUES ($1, 'test', 'webhook', $2, 'WS A Hook', $3, '{\"event\":\"test\"}'::jsonb,
                 'failed', 'rejected', statement_timestamp())
         RETURNING id",
    )
    .bind(&ws_a)
    .bind(dest_id_num)
    .bind(unique("rbac-del"))
    .fetch_one(&pool)
    .await
    .unwrap();

    // Non-administrator internal presets (compliance_manager, control_owner, contributor, approver)
    // and external roles (reviewer, tester, participant) must receive 403 role_not_allowed on all routes.
    let mut non_admins = Vec::new();
    for (id, preset) in [
        ("cm", "compliance_manager"),
        ("co", "control_owner"),
        ("ct", "contributor"),
        ("ap", "approver"),
    ] {
        let cookie = sign_in(&pool, &app, &ws_a, id, Role::Operator).await;
        sqlx::query(
            "UPDATE workspace_members SET presets = ARRAY[$3::member_preset]
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&ws_a)
        .bind(id)
        .bind(preset)
        .execute(&pool)
        .await
        .unwrap();
        non_admins.push((id, cookie));
    }
    for (id, role) in [
        ("rev", Role::Reviewer),
        ("tst", Role::Tester),
        ("prt", Role::Participant),
    ] {
        non_admins.push((id, sign_in(&pool, &app, &ws_a, id, role).await));
    }

    let routes: Vec<(Method, String, Option<Value>)> = vec![
        (Method::GET, format!("{DELIVERIES}/{delivery_id}"), None),
        (
            Method::POST,
            format!("{DELIVERIES}/{delivery_id}/retry"),
            None,
        ),
        (
            Method::PUT,
            SETTINGS.to_owned(),
            Some(json!({ "digestHourUtc": 7, "weeklyDigestDay": 1, "dueSoonDays": 7 })),
        ),
        (
            Method::POST,
            DESTINATIONS.to_owned(),
            Some(json!({
                "name": "Unauthorized",
                "kind": "webhook",
                "url": CUSTOM_WEBHOOK_URL,
                "events": ["connector_health"],
            })),
        ),
        (
            Method::PATCH,
            format!("{DESTINATIONS}/{dest_id}"),
            Some(json!({ "name": "Hijack" })),
        ),
        (Method::DELETE, format!("{DESTINATIONS}/{dest_id}"), None),
        (
            Method::POST,
            format!("{DESTINATIONS}/{dest_id}/rotate-secret"),
            None,
        ),
        (Method::POST, format!("{DESTINATIONS}/{dest_id}/test"), None),
    ];

    for (method, path, body) in &routes {
        let (unauth_status, _) = send_method(&app, method.clone(), path, None, body.clone()).await;
        assert_eq!(unauth_status, StatusCode::UNAUTHORIZED, "{method} {path}");
        for (who, cookie) in &non_admins {
            let (status, err) =
                call_method(&app, method.clone(), path, Some(cookie), body.clone()).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{who} {method} {path}: {err}"
            );
            assert_eq!(err["error"], "role_not_allowed", "{who} {method} {path}");
        }
    }

    // Cross-workspace reads and mutations return byte-identical 404 to missing IDs.
    let missing_id = "999999999";
    for (method, foreign_path, missing_path, body) in [
        (
            Method::GET,
            format!("{DELIVERIES}/{delivery_id}"),
            format!("{DELIVERIES}/{missing_id}"),
            None,
        ),
        (
            Method::POST,
            format!("{DELIVERIES}/{delivery_id}/retry"),
            format!("{DELIVERIES}/{missing_id}/retry"),
            None,
        ),
        (
            Method::PATCH,
            format!("{DESTINATIONS}/{dest_id}"),
            format!("{DESTINATIONS}/{missing_id}"),
            Some(json!({ "name": "Cross WS" })),
        ),
        (
            Method::DELETE,
            format!("{DESTINATIONS}/{dest_id}"),
            format!("{DESTINATIONS}/{missing_id}"),
            None,
        ),
        (
            Method::POST,
            format!("{DESTINATIONS}/{dest_id}/rotate-secret"),
            format!("{DESTINATIONS}/{missing_id}/rotate-secret"),
            None,
        ),
        (
            Method::POST,
            format!("{DESTINATIONS}/{dest_id}/test"),
            format!("{DESTINATIONS}/{missing_id}/test"),
            None,
        ),
    ] {
        let (s_foreign, b_foreign) = send_method(
            &app,
            method.clone(),
            &foreign_path,
            Some(&admin_b),
            body.clone(),
        )
        .await;
        let (s_missing, b_missing) =
            send_method(&app, method.clone(), &missing_path, Some(&admin_b), body).await;
        assert_eq!(s_foreign, StatusCode::NOT_FOUND, "{method} {foreign_path}");
        assert_eq!(s_missing, StatusCode::NOT_FOUND, "{method} {missing_path}");
        assert_eq!(
            b_foreign, b_missing,
            "cross-workspace 404 body must match missing"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn email_delivery_sanitizes_header_injection_in_policy_title() {
    let pool = pool().await;
    let (smtp_port, received) = fake_smtp().await;
    let cfg = config(Some(smtp_port), None);
    let workspace = unique("email-hdr");
    let address = format!("{workspace}@northwind.example");
    member(&pool, &workspace, "priya", Role::Operator, Some(&address)).await;
    let message = Message::PolicyAcknowledgementReminder {
        policy_id: 42,
        policy_title: "Security Policy\r\nBcc: attacker@evil.example\r\n\x07\u{2028}\u{2029}More"
            .to_owned(),
        revision: 1,
        due_on: today(&pool).await,
        overdue: false,
        assignment_id: None,
    };
    sqlx::query(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, recipient_member_id, dedupe_key, message, status)
         VALUES ($1, 'policy_acknowledgement_reminder', 'email', 'priya', $2, $3, 'pending')",
    )
    .bind(&workspace)
    .bind(unique("hdr"))
    .bind(sqlx::types::Json(&message))
    .execute(&pool)
    .await
    .unwrap();

    deliver(&pool, &cfg, &workspace).await;
    let msgs = received_by(&received, &address);
    assert_eq!(msgs.len(), 1);
    let (header_block, _) = msgs[0]
        .split_once("\r\n\r\n")
        .or_else(|| msgs[0].split_once("\n\n"))
        .expect("SMTP message must contain header/body separator");
    assert!(
        header_block
            .lines()
            .any(|line| line.to_ascii_lowercase().starts_with("subject:")),
        "expected Subject header in: {header_block}"
    );
    for line in header_block.lines() {
        assert!(
            !line.to_ascii_lowercase().starts_with("bcc:"),
            "injected Bcc header line found in headers: {header_block}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn patch_destination_rejects_private_metadata_retired_and_rebound_dns_urls() {
    let pool = pool().await;
    let seal = Arc::new(NotificationSeal::derive(&SEAL_BYTES));
    let save_app = app_with_destinations(
        &pool,
        None,
        Some(seal.clone()),
        Some(public_dns_hooks(None)),
    );
    let prod_app = app_with_destinations(&pool, None, Some(seal.clone()), None);
    let rebound_app = app_with_destinations(
        &pool,
        None,
        Some(seal.clone()),
        Some(fixed_dns_hooks("169.254.169.254", None)),
    );
    let workspace = unique("dest-patch-ssrf");
    let admin = sign_in(&pool, &save_app, &workspace, "ada", Role::Operator).await;

    let (status, webhook_created) = call_method(
        &save_app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "Webhook",
            "kind": "webhook",
            "url": CUSTOM_WEBHOOK_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{webhook_created}");
    let webhook_id = webhook_created["destination"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let webhook_id_num: i64 = webhook_id.parse().unwrap();

    let (status, teams_created) = call_method(
        &save_app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "Teams",
            "kind": "teams",
            "url": TEAMS_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{teams_created}");
    let teams_id = teams_created["destination"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let original_sealed_url: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_url FROM notification_destinations WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(webhook_id_num)
    .fetch_one(&pool)
    .await
    .unwrap();

    for bad_url in [
        "http://alerts.example.com/hook",
        "https://127.0.0.1/hook",
        "https://10.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/hook",
        "https://[::1]/hook",
        "https://[fc00::1]/hook",
        "https://[::ffff:169.254.169.254]/hook",
        "https://alerts.local/hook",
    ] {
        let (status, err) = call_method(
            &prod_app,
            Method::PATCH,
            &format!("{DESTINATIONS}/{webhook_id}"),
            Some(&admin),
            Some(json!({ "url": bad_url })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "PATCH {bad_url}: {err}");
        assert_eq!(err["error"], "invalid_endpoint_url", "PATCH {bad_url}");
    }

    // Teams PATCH refuses retired Office 365 Connector URLs with retired_teams_webhook.
    let (status, err) = call_method(
        &prod_app,
        Method::PATCH,
        &format!("{DESTINATIONS}/{teams_id}"),
        Some(&admin),
        Some(json!({ "url": "https://acme.webhook.office.com/webhookb2/abc" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "retired_teams_webhook");

    // Rebound DNS at PATCH save time is refused.
    let (status, err) = call_method(
        &rebound_app,
        Method::PATCH,
        &format!("{DESTINATIONS}/{webhook_id}"),
        Some(&admin),
        Some(json!({ "url": "https://alerts.northwind.example/v2/rebound" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "invalid_endpoint_url");

    // Original sealed URL remains untouched after all rejected PATCH attempts.
    let sealed_url_after: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_url FROM notification_destinations WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(webhook_id_num)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sealed_url_after, original_sealed_url);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn manual_retry_refuses_pending_and_suppressed_deliveries_with_409() {
    let pool = pool().await;
    let seal = Arc::new(NotificationSeal::derive(&SEAL_BYTES));
    let app = app_with_destinations(
        &pool,
        Some(config(None, None)),
        Some(seal.clone()),
        Some(public_dns_hooks(None)),
    );
    let workspace = unique("dest-retry-409");
    let admin = sign_in(&pool, &app, &workspace, "ada", Role::Operator).await;

    let (status, created) = call_method(
        &app,
        Method::POST,
        DESTINATIONS,
        Some(&admin),
        Some(json!({
            "name": "Hook",
            "kind": "webhook",
            "url": CUSTOM_WEBHOOK_URL,
            "events": ["connector_health"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let dest_id: i64 = created["destination"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let pending_id: i64 = sqlx::query_scalar(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, destination_id, destination_name_snapshot,
              dedupe_key, message, status)
         VALUES ($1, 'test', 'webhook', $2, 'Hook', $3, '{\"event\":\"test\"}'::jsonb, 'pending')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(dest_id)
    .bind(unique("pending-row"))
    .fetch_one(&pool)
    .await
    .unwrap();

    let suppressed_id: i64 = sqlx::query_scalar(
        "INSERT INTO notification_deliveries
             (workspace_id, event, channel, destination_id, destination_name_snapshot,
              dedupe_key, message, status, attempts, failure, finished_at)
         VALUES ($1, 'test', 'webhook', $2, 'Hook', $3, '{\"event\":\"test\"}'::jsonb,
                 'suppressed', 1, 'blocked_destination', statement_timestamp())
         RETURNING id",
    )
    .bind(&workspace)
    .bind(dest_id)
    .bind(unique("suppressed-row"))
    .fetch_one(&pool)
    .await
    .unwrap();

    for (label, id) in [("pending", pending_id), ("suppressed", suppressed_id)] {
        let (status, err) = call_method(
            &app,
            Method::POST,
            &format!("{DELIVERIES}/{id}/retry"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{label}: {err}");
        assert_eq!(err["error"], "notification_delivery_not_failed", "{label}");
    }

    let retry_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_deliveries
         WHERE workspace_id = $1 AND retried_from_delivery_id IS NOT NULL",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(retry_count, 0);
}
