//! Each member chooses how each kind of event reaches them: routing by those choices,
//! role defaults, workspace defaults, the digest, and the delivery log's record of the choice.

use axum::http::{Method, StatusCode};
use open_compliance_core::notification_events::{
    self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    app, app_state, config, deliver, fake_smtp, member, received_by, unique, with_isolated_pool,
};
use crate::{
    access::Role,
    control_register::tests::{call, sign_in},
    notifications::worker,
};

const MINE: &str = "/api/me/notifications/preferences";
const DEFAULTS: &str = "/api/notifications/defaults";

async fn put(app: &axum::Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, header};
    use tower::ServiceExt;
    let request = Request::builder()
        .method(Method::PUT)
        .uri(path)
        .header(header::ORIGIN, crate::control_register::tests::ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn emit_check_failed(pool: &PgPool, workspace: &str, check: &str, title: &str) {
    let mut tx = pool.begin().await.unwrap();
    notification_events::emit(
        &mut tx,
        NewNotificationEvent::new(
            workspace,
            NotificationEventKind::CheckFailed,
            format!("check_failed:{check}"),
            NotificationTarget::new("check", check, title, format!("/evidence?check={check}")),
            RecipientScope::Workspace,
        )
        .with_batch_key(format!("run:{check}")),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// `(member, event, status, failure, choice, choice_source)` for each delivery, oldest first.
async fn log(
    pool: &PgPool,
    workspace: &str,
) -> Vec<(
    Option<String>,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
)> {
    sqlx::query_as(
        "SELECT recipient_member_id, event, status, failure, choice, choice_source
         FROM notification_deliveries WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn choice_of<'a>(body: &'a Value, category: &str) -> Option<&'a Value> {
    body["categories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["category"] == category)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_member_who_turns_off_failed_checks_gets_nothing_and_the_log_records_the_suppression() {
    with_isolated_pool("oc_notify_choice", |pool| async move {
        let (port, received) = fake_smtp().await;
        let config = config(Some(port), None);
        let workspace = unique("notify-choice");
        let ada = format!("ada-{workspace}@northwind.example");
        let ben = format!("ben-{workspace}@northwind.example");
        member(&pool, &workspace, "ada", Role::Operator, Some(&ada)).await;
        member(&pool, &workspace, "ben", Role::Operator, Some(&ben)).await;
        let app = app(&pool, Some(super::config(Some(port), None)));

        let ada_cookie = sign_in(&pool, &app, &workspace, "ada", Role::Operator).await;
        let (status, body) = put(
            &app,
            MINE,
            &ada_cookie,
            json!({ "categories": [{ "category": "failed_checks", "choice": "off", "inApp": true }], "digest": "daily" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let failed = choice_of(&body, "failed_checks").unwrap();
        assert_eq!(failed["choice"], "off");
        assert_eq!(failed["source"], "member");

        let ben_cookie = sign_in(&pool, &app, &workspace, "ben", Role::Operator).await;
        let (status, _) = put(
            &app,
            MINE,
            &ben_cookie,
            json!({ "categories": [{ "category": "failed_checks", "choice": "immediate", "inApp": true }], "digest": "daily" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        emit_check_failed(&pool, &workspace, "chk-mfa", "MFA enforced for administrators").await;
        let state = app_state(&pool, None);
        worker::run_once(&state, &config).await.unwrap();
        deliver(&pool, &config, &workspace).await;
        worker::run_once(&state, &config).await.unwrap();

        // Ben gets one message for the event, as it happens, and no digest repeats it.
        let ben_messages = received_by(&received, &ben);
        assert_eq!(ben_messages.len(), 1);
        assert!(ben_messages[0].contains("A check failed: MFA enforced for administrators"));
        assert!(received_by(&received, &ada).is_empty());

        let rows = log(&pool, &workspace).await;
        assert_eq!(
            rows,
            vec![
                (
                    Some("ada".into()),
                    "check_failed".into(),
                    "suppressed".into(),
                    Some("opted_out".into()),
                    Some("off".into()),
                    Some("member".into()),
                ),
                (
                    Some("ben".into()),
                    "check_failed".into(),
                    "sent".into(),
                    None,
                    Some("immediate".into()),
                    Some("member".into()),
                ),
            ]
        );

        // The delivery log answers with the choice that caused each message.
        let (status, body) = call(&app, "/api/notifications", Some(&ada_cookie), None).await;
        assert_eq!(status, StatusCode::OK);
        let suppressed = body["deliveries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|delivery| delivery["recipientMemberId"] == "ada")
            .unwrap();
        assert_eq!(suppressed["failure"], "opted_out");
        assert_eq!(suppressed["choice"], "off");
        assert_eq!(suppressed["choiceSource"], "member");

        // The event was handed to delivery once: another run sends nothing more.
        worker::run_once(&state, &config).await.unwrap();
        deliver(&pool, &config, &workspace).await;
        assert_eq!(log(&pool, &workspace).await.len(), 2);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_new_member_gets_role_defaults_and_digest_choices_wait_for_the_digest() {
    with_isolated_pool("oc_notify_default", |pool| async move {
        let (port, received) = fake_smtp().await;
        let config = config(Some(port), None);
        let workspace = unique("notify-default");
        let priya = format!("priya-{workspace}@northwind.example");
        member(&pool, &workspace, "priya", Role::Operator, Some(&priya)).await;
        member(&pool, &workspace, "rhea", Role::Reviewer, Some("rhea@auditor.example")).await;
        member(&pool, &workspace, "pat", Role::Participant, Some("pat@northwind.example")).await;
        let app = app(&pool, Some(super::config(Some(port), None)));

        // An administrator without choices of their own gets the defaults.
        let priya_cookie = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
        let (status, body) = call(&app, MINE, Some(&priya_cookie), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(choice_of(&body, "failed_checks").unwrap()["choice"], "digest");
        assert_eq!(choice_of(&body, "failed_checks").unwrap()["source"], "role");
        assert_eq!(choice_of(&body, "assignments").unwrap()["choice"], "immediate");
        assert_eq!(body["digest"], "daily");
        assert_eq!(body["emailConfigured"], true);
        assert_eq!(body["hasContactEmail"], true);

        // A reviewer is asked only about the events that can reach a reviewer, and cannot choose others.
        let rhea_cookie = sign_in(&pool, &app, &workspace, "rhea", Role::Reviewer).await;
        let (status, body) = call(&app, MINE, Some(&rhea_cookie), None).await;
        assert_eq!(status, StatusCode::OK);
        let listed: Vec<&str> = body["categories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["category"].as_str().unwrap())
            .collect();
        assert_eq!(
            listed,
            ["due_reminders", "auditor_follow_ups", "engagement_access"]
        );
        let (status, _) = put(
            &app,
            MINE,
            &rhea_cookie,
            json!({ "categories": [{ "category": "failed_checks", "choice": "off", "inApp": true }], "digest": "daily" }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Workspace defaults are an administrator's, and members follow them until they choose.
        let pat_cookie = sign_in(&pool, &app, &workspace, "pat", Role::Participant).await;
        let (status, _) = call(&app, DEFAULTS, Some(&pat_cookie), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, body) = put(
            &app,
            DEFAULTS,
            &priya_cookie,
            json!({ "categories": [{ "category": "assignments", "choice": "digest", "inApp": true }] }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, body) = call(&app, MINE, Some(&pat_cookie), None).await;
        assert_eq!(choice_of(&body, "assignments").unwrap()["choice"], "digest");
        assert_eq!(choice_of(&body, "assignments").unwrap()["source"], "workspace");

        // A failed check waits for Priya's digest, which lists it once.
        emit_check_failed(&pool, &workspace, "chk-backup", "Backups are encrypted").await;
        let state = app_state(&pool, None);
        worker::run_once(&state, &config).await.unwrap();
        deliver(&pool, &config, &workspace).await;

        let messages = received_by(&received, &priya);
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(messages[0].contains("Updates since your last digest"));
        assert!(messages[0].contains("A check failed: Backups are encrypted"));
        let rows = log(&pool, &workspace).await;
        assert_eq!(
            rows,
            vec![(
                Some("priya".into()),
                "work_digest".into(),
                "sent".into(),
                None,
                Some("digest".into()),
                Some("role".into()),
            )]
        );
        // The reviewer and the participant are not told about failed checks at all.
        assert!(received_by(&received, "rhea@auditor.example").is_empty());
        assert!(received_by(&received, "pat@northwind.example").is_empty());
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_member_whose_digest_is_off_gets_no_digest() {
    with_isolated_pool("oc_notify_cadence", |pool| async move {
        let (port, received) = fake_smtp().await;
        let config = config(Some(port), None);
        let workspace = unique("notify-cadence");
        let address = format!("{workspace}@northwind.example");
        super::assignee_with_work(&pool, &workspace, "priya", &address).await;
        let app = app(&pool, Some(super::config(Some(port), None)));
        let cookie = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
        let (status, body) = put(
            &app,
            MINE,
            &cookie,
            json!({ "categories": [], "digest": "off" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["digest"], "off");

        worker::prepare_digests(&app_state(&pool, None), &config)
            .await
            .unwrap();
        deliver(&pool, &config, &workspace).await;
        assert!(received_by(&received, &address).is_empty());
        assert!(log(&pool, &workspace).await.is_empty());
    })
    .await;
}

/// The token in an email's "Turn off these emails" link, with quoted-printable line breaks undone.
fn unsubscribe_token(message: &str) -> String {
    let joined = message.replace("=\r\n", "").replace("=\n", "");
    let start = joined
        .find("/unsubscribe?token=")
        .expect("the email links to its unsubscribe page")
        + "/unsubscribe?token=".len();
    joined[start..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit() || *c == '.')
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_inbox_keeps_what_email_leaves_out_and_an_unsubscribe_link_turns_off_one_kind_of_email()
{
    use std::sync::Arc;

    use crate::notifications::destinations::NotificationSeal;
    use axum::Extension;

    with_isolated_pool("oc_notify_inbox", |pool| async move {
        let (port, received) = fake_smtp().await;
        let config = config(Some(port), None);
        let workspace = unique("notify-inbox");
        let ada = format!("ada-{workspace}@northwind.example");
        member(&pool, &workspace, "ada", Role::Operator, Some(&ada)).await;
        let seal = Arc::new(NotificationSeal::derive(&[0x3c; 32]));
        let app = app(&pool, Some(super::config(Some(port), None))).layer(Extension(seal.clone()));
        let cookie = sign_in(&pool, &app, &workspace, "ada", Role::Operator).await;

        // No email for failed checks, but they still show in the app.
        let (status, body) = put(
            &app,
            MINE,
            &cookie,
            json!({ "categories": [{ "category": "failed_checks", "choice": "off", "inApp": true }], "digest": "daily" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(choice_of(&body, "failed_checks").unwrap()["inApp"], true);

        emit_check_failed(&pool, &workspace, "chk-mfa", "MFA enforced for administrators").await;
        let state = app_state(&pool, None);
        worker::run_once_with_seal(&state, &config, Some(&seal)).await.unwrap();
        assert!(received_by(&received, &ada).is_empty());

        let (status, inbox) = call(&app, "/api/me/inbox", Some(&cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{inbox}");
        let items = inbox["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{inbox}");
        assert_eq!(items[0]["category"], "failed_checks");
        assert!(items[0]["title"].as_str().unwrap().contains("MFA enforced for administrators"));
        assert!(items[0]["readAt"].is_null());
        assert_eq!(inbox["unread"], 1);
        let (_, unread) = call(&app, "/api/me/inbox/unread", Some(&cookie), None).await;
        assert_eq!(unread["unread"], 1);

        // Reading it clears the count; a request naming both ids and all is refused.
        let (status, _) = call(
            &app,
            "/api/me/inbox/read",
            Some(&cookie),
            Some(json!({ "ids": [items[0]["id"]], "all": true })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, read) = call(&app, "/api/me/inbox/read", Some(&cookie), Some(json!({ "all": true }))).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(read["unread"], 0);

        // With email back on, the email carries a one-click unsubscribe link for that kind of email.
        let (status, _) = put(
            &app,
            MINE,
            &cookie,
            json!({ "categories": [{ "category": "failed_checks", "choice": "immediate", "inApp": true }], "digest": "daily" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        emit_check_failed(&pool, &workspace, "chk-backup", "Backups are encrypted").await;
        worker::run_once_with_seal(&state, &config, Some(&seal)).await.unwrap();
        let messages = received_by(&received, &ada);
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(messages[0].contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"));
        assert!(messages[0].contains("/settings/notifications"));
        let token = unsubscribe_token(&messages[0]);

        // A changed token opens nothing; opening the real link changes nothing until it is confirmed.
        // Swap the last character for a different one: a token that already ends in `0` would otherwise stay the same.
        let last = if token.ends_with('0') { '1' } else { '0' };
        let forged = format!("{}{last}", &token[..token.len() - 1]);
        let (status, _) = call(&app, &format!("/api/notifications/unsubscribe?token={forged}"), None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let path = format!("/api/notifications/unsubscribe?token={token}");
        let (status, described) = call(&app, &path, None, None).await;
        assert_eq!(status, StatusCode::OK, "{described}");
        assert_eq!(described, json!({ "category": "failed_checks", "off": false }));
        let (status, confirmed) = call(&app, &path, None, Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{confirmed}");
        assert_eq!(confirmed["off"], true);

        // Only that kind of email is off; the inbox still shows it.
        let (_, mine) = call(&app, MINE, Some(&cookie), None).await;
        let failed = choice_of(&mine, "failed_checks").unwrap();
        assert_eq!(failed["choice"], "off");
        assert_eq!(failed["inApp"], true);
        assert_eq!(choice_of(&mine, "assignments").unwrap()["choice"], "immediate");
    })
    .await;
}
