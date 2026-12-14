use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{ORIGIN, app, config, fake_smtp, member, pool, received_by, unique};
use crate::{access::Role, control_register::tests::sign_in, members};

const SEND: &str = "/api/invitations/email";

async fn send(app: &Router, cookie: &str, code: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(SEND)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn available(app: &Router, cookie: &str) -> Value {
    let response = app
        .clone()
        .oneshot(
            Request::get(SEND)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice::<Value>(&bytes).unwrap()["available"].clone()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_live_code_is_emailed_only_to_its_own_member_and_nothing_is_stored() {
    let pool = pool().await;
    let (port, received) = fake_smtp().await;
    let workspace = unique("invite-email");
    let address = format!("{workspace}-ana@northwind.example");
    member(&pool, &workspace, "owner", Role::Operator, None).await;
    member(&pool, &workspace, "ana", Role::Participant, Some(&address)).await;
    member(&pool, &workspace, "noor", Role::Participant, None).await;
    let app = app(&pool, Some(config(Some(port), None)));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    assert_eq!(available(&app, &operator).await, true);

    let code = members::codes::issue_code(&pool, &workspace, "ana", Role::Participant, None)
        .await
        .unwrap();
    let outbox_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_deliveries WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, body) = send(&app, &operator, &code).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let messages = received_by(&received, &address);
    assert_eq!(messages.len(), 1);
    // The body is quoted-printable: undo its soft line breaks and its encoded `=`.
    let text = messages[0].replace("=\n", "").replace("=3D", "=");
    assert!(text.contains(&format!("{ORIGIN}/#code={code}")));
    assert!(text.contains("invited you"));
    let outbox_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_deliveries WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outbox_after, outbox_before);

    // A member who signed in before gets a sign-in link, not an invitation, even after
    // evidence retention removed the access events that recorded the sign-in.
    sqlx::query(
        "UPDATE workspace_members SET first_signed_in_at = statement_timestamp()
         WHERE workspace_id = $1 AND member_id = 'ana'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let returning = members::codes::issue_code(&pool, &workspace, "ana", Role::Participant, None)
        .await
        .unwrap();
    assert_eq!(
        send(&app, &operator, &returning).await.0,
        StatusCode::NO_CONTENT
    );
    let messages = received_by(&received, &address);
    assert_eq!(messages.len(), 2);
    let text = messages[1].replace("=\n", "").replace("=3D", "=");
    assert!(text.contains(&format!("{ORIGIN}/#code={returning}")));
    assert!(!text.contains("invited you"));

    // A code that is not live in this workspace sends nothing.
    let other = unique("invite-email-other");
    member(&pool, &other, "eve", Role::Participant, Some(&address)).await;
    let foreign = members::codes::issue_code(&pool, &other, "eve", Role::Participant, None)
        .await
        .unwrap();
    assert_eq!(
        send(&app, &operator, &foreign).await.0,
        StatusCode::NOT_FOUND
    );
    let unknown = crate::access::random_token().unwrap();
    assert_eq!(
        send(&app, &operator, &unknown).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(received_by(&received, &address).len(), 2);

    // A member without an email gets no message; the link is copied instead.
    let noor = members::codes::issue_code(&pool, &workspace, "noor", Role::Participant, None)
        .await
        .unwrap();
    let (status, body) = send(&app, &operator, &noor).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "member_email_missing");

    // Without server email nothing is offered or sent.
    let without_email = super::app(&pool, None);
    assert_eq!(available(&without_email, &operator).await, false);
    let (status, body) = send(&without_email, &operator, &code).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "notifications_not_configured");
}
