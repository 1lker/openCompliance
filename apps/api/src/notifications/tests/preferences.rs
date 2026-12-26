//! Each member chooses how each kind of event reaches them: routing by those choices,
//! role defaults, workspace defaults, the digest, and the delivery log's record of the choice.

use axum::http::{Method, StatusCode};
use open_compliance_core::notices::{self, Approvers, Change};
use open_compliance_core::notification_events::{
    self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
};
use open_compliance_core::route_guard::MANAGE_PROGRAM;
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
async fn a_new_member_gets_role_defaults_and_digest_choices_wait_for_the_digest() {
    with_isolated_pool("oc_notify_default", |pool| async move {
        // The days of the digests are counted from one today.
        open_compliance_core::test_support::utc_today(&pool).await;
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

        // What Pat could open when it was written, but not any more, is left out of the digest.
        // What Pat asked for themselves stays, and a page nobody listed is refused.
        let own_change: i64 = sqlx::query_scalar(
            "INSERT INTO change_records
                 (workspace_id, title, category, change_type, state, requester_member_id)
             VALUES ($1, 'Rotate keys', 'cloud-console-and-iam', 'normal', 'draft', 'pat')
             RETURNING id",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        let own_change = format!("/changes/{own_change}");
        for (link, title) in [
            (own_change.as_str(), "A decision was recorded on Rotate keys"),
            ("/changes/7", "A decision was recorded on Open the firewall"),
            ("/somewhere-new/7", "You were assigned Salary review"),
            ("/audits/findings?finding=7", "You were assigned Exposed admin panel"),
            ("/trust-center?section=access", "New access request in the Trust Center"),
            ("/vulnerabilities/7", "Your approval is asked for Log4j"),
            ("/my-work?peek=evidence_request%3A7%3A7", "You were assigned Backup proof"),
            ("/my-work", "You were assigned 2 items"),
        ] {
            sqlx::query(
                "INSERT INTO notification_digest_items
                     (workspace_id, member_id, category, dedupe_key, title, link_path)
                 VALUES ($1, 'pat', 'assignments', $2, $2, $3)",
            )
            .bind(&workspace)
            .bind(title)
            .bind(link)
            .execute(&pool)
            .await
            .unwrap();
        }

        // The same holds for a message already queued when Pat lost access.
        sqlx::query(
            "INSERT INTO notification_deliveries
                 (workspace_id, event, channel, recipient_member_id, dedupe_key, message, status)
             VALUES ($1, 'approval_requested', 'email', 'pat', 'lost-access', $2, 'pending')",
        )
        .bind(&workspace)
        .bind(json!({
            "event": "update", "kind": "approval_requested", "category": "approvals",
            "headline": "Your approval is asked for Heartbleed",
            "targetKind": "vulnerability", "targetId": "7", "linkPath": "/vulnerabilities/7",
        }))
        .execute(&pool)
        .await
        .unwrap();

        // A failed check waits for Priya's digest, which lists it once, in the language they read the app in.
        let read_in = |language: &'static str| {
            sqlx::query(
                "UPDATE workspace_members SET interface_language = $2
                 WHERE workspace_id = $1 AND member_id = 'priya'",
            )
            .bind(&workspace)
            .bind(language)
            .execute(&pool)
        };
        read_in("de").await.unwrap();
        sqlx::query(
            "INSERT INTO checks
                 (workspace_id, id, title, description, repository, checked_at, status, rule)
             SELECT $1, id, 'Backups are encrypted', 'Fixture', 'northwind/api',
                    statement_timestamp(), 'failed', 'Fixture'
             FROM unnest(ARRAY['chk-backup', 'chk-2', 'chk-3', 'chk-4']) id",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        emit_check_failed(&pool, &workspace, "chk-backup", "Backups are encrypted").await;
        let state = app_state(&pool, None);
        // The relay is down for every attempt of yesterday's digest. Today's still lists its updates.
        let unreachable = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        worker::run_once(&state, &super::config(Some(unreachable.port()), None)).await.unwrap();
        assert!(log(&pool, &workspace).await.iter().any(|row| {
            (row.0.as_deref(), row.1.as_str(), row.2.as_str()) == (Some("priya"), "work_digest", "failed")
        }));
        super::github_installation::advance_digest_day(&pool, &workspace, 1).await;
        worker::run_once(&state, &config).await.unwrap();
        deliver(&pool, &config, &workspace).await;

        let messages = received_by(&received, &priya);
        assert_eq!(messages.len(), 1, "{messages:?}");
        let digest = messages[0].replace("=\n", "");
        assert!(digest.contains("Mitteilungen seit Ihrer letzten"), "{digest}");
        assert!(digest.contains("fehlgeschlagen: Backups are encrypted"), "{digest}");
        read_in("auto").await.unwrap();
        let mut rows = log(&pool, &workspace).await;
        rows.retain(|row| row.0.as_deref() == Some("priya") && row.2 != "failed");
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
        // An address that is refused for good gets no second digest, and one that a fault keeps back
        // ends after some days, so neither collects updates without end: only the newest is left.
        let waiting = || {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM notification_digest_items
                 WHERE workspace_id = $1 AND member_id = 'priya' AND digested_at IS NULL",
            )
            .bind(&workspace)
            .fetch_one(&pool)
        };
        let (refusing, _) = super::fake_smtp_answering(b"550 no such mailbox\r\n").await;
        let (busy, _) = super::fake_smtp_answering(b"451 try later\r\n").await;
        for (step, port, first_digest_days_ago, left) in [(2, refusing, 0, 0), (3, busy, 0, 1), (4, busy, 5, 1)] {
            super::github_installation::advance_digest_day(&pool, &workspace, step).await;
            let key = format!("chk-{step}");
            emit_check_failed(&pool, &workspace, &key, "Disks are encrypted").await;
            sqlx::query(
                "WITH item AS (
                     UPDATE notification_digest_items SET occurred_at = occurred_at - make_interval(days => $2)
                     WHERE workspace_id = $1 AND member_id = 'priya' AND digested_at IS NULL)
                 UPDATE notification_digests SET prepared_at = prepared_at - make_interval(days => $2)
                 WHERE workspace_id = $1 AND member_id = 'priya'",
            )
            .bind(&workspace)
            .bind(first_digest_days_ago)
            .execute(&pool)
            .await
            .unwrap();
            worker::run_once(&state, &super::config(Some(port), None)).await.unwrap();
            assert_eq!(waiting().await.unwrap(), left, "after digest {step}");
        }
        // The reviewer and the participant are not told about failed checks at all.
        assert!(received_by(&received, "rhea@auditor.example").is_empty());
        let messages = received_by(&received, "pat@northwind.example");
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(messages[0].contains("You were assigned 2 items"));
        assert!(messages[0].contains("A decision was recorded on Rotate keys"));
        for left_out in [
            "A check failed", "Log4j", "Backup proof", "Open the firewall", "Salary review",
            "Heartbleed", "Exposed admin panel", "access request",
        ] {
            assert!(!messages[0].contains(left_out), "{messages:?}");
        }
        let withheld = log(&pool, &workspace).await.into_iter().find(|row| row.1 == "approval_requested");
        let withheld = withheld.expect("the queued message stays in the log");
        assert_eq!((withheld.2.as_str(), withheld.3.as_deref()), ("suppressed", Some("no_access")));

        // A notice added while an earlier one of its batch waits for its retry goes out on its own:
        // those the first attempt already reached would never hear about it.
        let mut connection = pool.acquire().await.unwrap();
        for (event, attempts) in [("retried", 1), ("added", 0)] {
            notification_events::emit_in_connection(
                &mut connection,
                NewNotificationEvent::new(
                    &workspace,
                    NotificationEventKind::ApprovalRequested,
                    event,
                    NotificationTarget::new("risk", "7", event, "/my-work"),
                    RecipientScope::members(["priya"]),
                )
                .with_batch_key("one-batch"),
            )
            .await
            .unwrap();
            sqlx::query(
                "UPDATE notification_events SET attempts = $3
                 WHERE workspace_id = $1 AND dedupe_key = $2",
            )
            .bind(&workspace)
            .bind(event)
            .bind(attempts)
            .execute(&mut *connection)
            .await
            .unwrap();
        }
        // Those who decide on access hear of a visitor's request, and a tester of a finding of theirs only.
        notices::approval_asked(
            &mut connection,
            Change {
                workspace: &workspace,
                actor: None,
                kind: notification_events::ACCESS_REQUEST_TARGET,
                id: "request-1",
                title: "Trust Center access request",
                link: "/trust-center?section=access",
            },
            NotificationEventKind::ApprovalRequested,
            "new",
            Approvers::All(MANAGE_PROGRAM),
            &[],
        )
        .await
        .unwrap();
        drop(connection);
        for tester in ["tess", "tom"] {
            member(&pool, &workspace, tester, Role::Tester, None).await;
        }
        let finding = json!({
            "workspaceId": workspace, "memberId": "priya", "requestId": "finding-1",
            "title": "Exposed admin panel", "scope": "Authorized test scope",
            "testerMemberId": "tess", "remediationOwnerMemberId": "priya",
        });
        let (status, body) =
            call(&app, "/api/external-findings", Some(&priya_cookie), Some(finding)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        sqlx::query(
            "INSERT INTO notification_events
                 (workspace_id, event_kind, category, dedupe_key, target_kind, target_id, target_title,
                  link_path, recipient_scope)
             SELECT workspace_id, event_kind, category, 'other-tester', target_kind, target_id,
                    target_title, link_path, '{\"kind\": \"members\", \"ids\": [\"tom\"]}'
             FROM notification_events WHERE workspace_id = $1 AND target_kind = 'external_finding'",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        // A training reaches the inbox of the participant it is assigned to.
        let training = json!({
            "workspaceId": workspace, "memberId": "priya", "requestId": "training-1",
            "title": "Security awareness", "materialKind": "video",
            "materialUrl": "https://videos.example.com/awareness", "dueDays": 30,
            "renewalMonths": 12, "audience": { "everyone": true },
        });
        let (status, body) =
            call(&app, "/api/program/trainings", Some(&priya_cookie), Some(training)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        worker::run_once(&state, &config).await.unwrap();
        let findings: Vec<(String, String)> = sqlx::query_as(
            "SELECT recipient_member_id, title FROM in_app_notifications
             WHERE workspace_id = $1 AND target_kind = 'external_finding'",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            findings,
            [("tess".into(), "You were assigned Exposed admin panel".into())]
        );
        let trained: Vec<String> = sqlx::query_scalar(
            "SELECT recipient_member_id FROM in_app_notifications
             WHERE workspace_id = $1 AND target_kind = 'training'
               AND title = 'You were assigned Security awareness'",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(trained.contains(&"pat".to_owned()), "{trained:?}");
        assert!(!trained.contains(&"priya".to_owned()), "{trained:?}");
        let told: Vec<String> = sqlx::query_scalar(
            "SELECT title FROM in_app_notifications
             WHERE workspace_id = $1 AND recipient_member_id = 'priya'
               AND event_kind = 'approval_requested' ORDER BY title",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            told,
            [
                "New access request in the Trust Center",
                "Your approval is asked for added",
                "Your approval is asked for retried"
            ]
        );

        // A digest that is sent late counts Pat's due work, and leaves out what Pat may no longer open.
        sqlx::query(
            "INSERT INTO notification_deliveries
                 (workspace_id, event, channel, recipient_member_id, dedupe_key, message, status)
             VALUES ($1, 'work_digest', 'email', 'pat', 'late-digest', $2, 'pending')",
        )
        .bind(&workspace)
        .bind(json!({
            "event": "work_digest",
            "lines": [{"title": "Payroll restore test", "dueOn": "2026-01-05", "overdue": true, "leaver": false}],
            "more": 0,
            "updates": [
                {"text": "Your approval is asked for Heartbleed", "linkPath": "/vulnerabilities/7", "category": "approvals"},
                {"text": "You were assigned a mystery", "linkPath": "/my-work"},
            ],
        }))
        .execute(&pool)
        .await
        .unwrap();
        deliver(&pool, &config, &workspace).await;
        let messages = received_by(&received, "pat@northwind.example");
        let late = messages.last().unwrap();
        assert!(late.contains("1 item assigned to you due soon or overdue"), "{late}");
        assert!(late.contains("1 update since your last digest"), "{late}");
        for left_out in ["Payroll", "Heartbleed", "mystery"] {
            assert!(!late.contains(left_out), "{late}");
        }

        // An inbox item keeps its place but not the title once Pat may not open the record.
        for (key, link) in [("ended", "/vulnerabilities/7"), ("open", "/my-work")] {
            sqlx::query(
                "INSERT INTO in_app_notifications
                     (workspace_id, recipient_member_id, category, event_kind, dedupe_key, title,
                      target_kind, target_id, target_title, link_path)
                 VALUES ($1, 'pat', 'approvals', 'approval_requested', $2, $2,
                         'vulnerability', '7', $2, $3)",
            )
            .bind(&workspace)
            .bind(key)
            .bind(link)
            .execute(&pool)
            .await
            .unwrap();
        }
        let pat_cookie = sign_in(&pool, &app, &workspace, "pat", Role::Participant).await;
        let (status, body) = call(&app, "/api/me/inbox", Some(&pat_cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let items = body["items"].as_array().unwrap();
        let shown = |title: &str| items.iter().find(|item| item["title"] == title);
        assert!(shown("ended").is_none(), "{body}");
        assert_eq!(shown("").unwrap()["accessEnded"], true, "{body}");
        assert_eq!(shown("open").unwrap()["accessEnded"], false, "{body}");

        // A reply reaches the others who wrote in its thread: not its author, nor one who can no longer open the record.
        let mut cookies = vec![priya_cookie];
        for writer in ["omar", "nina"] {
            cookies.push(sign_in(&pool, &app, &workspace, writer, Role::Operator).await);
        }
        let control = json!({
            "workspaceId": workspace, "memberId": "priya", "requestId": "control-1",
            "title": "Change approval", "objective": "Require approval before release.",
            "scope": "Production releases", "ownerMemberId": "priya", "applicability": "applicable",
            "applicabilityRationale": "Releases reach customers.", "nextReviewOn": "2099-03-01",
        });
        let (status, control) = call(&app, "/api/controls", Some(&cookies[0]), Some(control)).await;
        assert_eq!(status, StatusCode::CREATED, "{control}");
        let mut thread = Value::Null;
        for (step, writer) in [0, 1, 2, 0].into_iter().enumerate() {
            if step == 3 {
                sqlx::query(
                    "UPDATE workspace_members SET presets = ARRAY['contributor']::member_preset[]
                     WHERE workspace_id = $1 AND member_id = 'nina'",
                )
                .bind(&workspace)
                .execute(&pool)
                .await
                .unwrap();
            }
            let author = ["priya", "omar", "nina"][writer];
            let comment = json!({
                "workspaceId": workspace, "memberId": author,
                "requestId": format!("comment-{step}"), "recordKind": "control",
                "recordId": control["control"]["id"], "replyToId": thread, "body": "SECRET-COMMENT",
            });
            let (status, comment) =
                call(&app, "/api/comments", Some(&cookies[writer]), Some(comment)).await;
            assert_eq!(status, StatusCode::CREATED, "{comment}");
            if step == 0 {
                thread = comment["id"].clone();
            }
        }
        let told: Vec<(String, String)> = sqlx::query_as(
            "SELECT recipient_member_id, title FROM in_app_notifications
             WHERE workspace_id = $1 AND event_kind = 'comment_reply' ORDER BY id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        let members: Vec<&str> = told.iter().map(|(member, _)| member.as_str()).collect();
        assert_eq!(members, ["priya", "omar", "priya", "omar"], "{told:?}");
        assert!(told.iter().all(|(_, title)| !title.contains("SECRET")), "{told:?}");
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
        // The change is in Activity once: saving the same choices again is no change.
        let (status, _) = put(&app, MINE, &cookie, json!({ "categories": [], "digest": "off" })).await;
        assert_eq!(status, StatusCode::OK);
        let recorded: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND member_id = 'priya' AND kind = 'member_notifications_changed'",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(recorded, 1);

        worker::prepare_digests(&app_state(&pool, None), &config)
            .await
            .unwrap();
        deliver(&pool, &config, &workspace).await;
        assert!(received_by(&received, &address).is_empty());
        assert!(log(&pool, &workspace).await.is_empty());
    })
    .await;
}
