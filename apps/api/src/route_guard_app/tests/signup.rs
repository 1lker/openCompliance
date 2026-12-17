use super::*;
use axum::http::StatusCode as S;
use open_compliance_core::{
    outbound_mail::Mailer,
    signin_throttle::{Settings, SignInThrottle},
};
use open_compliance_identity::platform::signup::process_pending;

const START: &str = "/api/signup";
const CONFIRM: &str = "/api/signup/confirm";

async fn post(
    app: &Router,
    path: &str,
    input: &Value,
    source: u8,
) -> (StatusCode, axum::body::Bytes) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::HOST, "wrong.example")
                .header(header::ORIGIN, ORIGIN)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [192, 0, 2, source],
                    443,
                ))))
                .body(Body::from(input.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    (
        response.status(),
        to_bytes(response.into_body(), 4096).await.unwrap(),
    )
}

async fn members(pool: &PgPool, email: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM workspace_member_profiles WHERE contact_email=$1")
        .bind(email)
        .fetch_one(pool)
        .await
        .unwrap()
}

pub(super) async fn exercise(pool: &PgPool) {
    let mut deployment = state(pool.clone());
    deployment.access.approval_example = false;
    deployment.access.signup_open = false;
    for shared in [false, true] {
        deployment.access.multi_workspace = shared;
        let disabled = crate::app(deployment.clone(), Path::new("unused"));
        let missing = post(&disabled, "/api/missing", &json!({}), 1).await;
        assert_eq!(missing.0, S::NOT_FOUND);
        for path in [START, CONFIRM] {
            assert_eq!(post(&disabled, path, &json!({}), 1).await, missing);
        }
        for path in ["/signup", "/signup/", START] {
            let response = disabled
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), S::NOT_FOUND);
            assert_eq!(
                to_bytes(response.into_body(), 4096).await.unwrap(),
                missing.1
            );
        }
    }
    let mailbox = std::sync::Arc::new(platform::Mailbox::default());
    let mailer: Mailer = mailbox.clone();
    let latest = || {
        let messages = mailbox.0.lock().unwrap();
        let (_, subject, body) = messages.last().unwrap();
        assert!(!subject.contains('<'));
        assert!(!body.contains("wrong.example"));
        let code = body
            .split_once(&format!("{ORIGIN}/signup#confirm="))
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap();
        assert!(access::digest_token(code).is_some());
        code.to_owned()
    };
    let fresh = access::random_token().unwrap();
    let email = format!("{}@example.org", &fresh[..20]);
    let input = json!({"company":format!("Company <&> {fresh}"),"name":"Owner","email":email});
    deployment.access.signup_approval = true;
    let build = |deployment: &AppState| {
        crate::app(deployment.clone(), Path::new("unused"))
            .layer(axum::Extension(mailer.clone()))
            .layer(axum::Extension(SignInThrottle::new(Settings::default())))
    };
    let approval = build(&deployment);
    for (key, value) in [
        ("id", "default"),
        ("company", "x\u{202e}y"),
        ("name", "x\ny"),
        ("company", &"x".repeat(161)),
        ("email", "x@a.org\r\nBcc:x@a.org"),
    ] {
        let mut invalid = input.clone();
        invalid[key] = json!(value);
        assert_eq!(post(&approval, START, &invalid, 1).await.0, S::BAD_REQUEST);
    }
    assert!(mailbox.0.lock().unwrap().is_empty());
    let accepted = post(&approval, START, &input, 2).await;
    assert_eq!(accepted.0, S::ACCEPTED);
    assert_eq!(members(pool, &email).await, 0);
    let token = latest();
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT confirmation_digest FROM company_signup_requests WHERE email=$1",
    )
    .bind(&email)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(stored, access::digest_token(&token).unwrap());
    let proof = json!({"token":token});
    let (left, right) = tokio::join!(
        post(&approval, CONFIRM, &proof, 2),
        post(&approval, CONFIRM, &proof, 2)
    );
    assert!(matches!(
        (left.0, right.0),
        (S::ACCEPTED, S::BAD_REQUEST) | (S::BAD_REQUEST, S::ACCEPTED)
    ));
    process_pending(&deployment, &mailer).await;
    assert_eq!(members(pool, &email).await, 0);
    let queued:bool=sqlx::query_scalar("SELECT confirmed_at IS NOT NULL AND confirmation_digest IS NULL FROM company_signup_requests WHERE email=$1")
        .bind(&email).fetch_one(pool).await.unwrap();
    assert!(queued);
    sqlx::query(
        "UPDATE company_signup_requests SET expires_at=now()-interval '1 minute' WHERE email=$1",
    )
    .bind(&email)
    .execute(pool)
    .await
    .unwrap();
    process_pending(&deployment, &mailer).await;
    assert_eq!(members(pool, &email).await, 0);

    deployment.access.signup_approval = false;
    deployment.access.signup_open = true;
    let open = build(&deployment);
    assert_eq!(post(&open, START, &input, 3).await, accepted);
    let token = latest();
    sqlx::query(
        "UPDATE company_signup_requests SET expires_at=now()-interval '1 minute' WHERE email=$1",
    )
    .bind(&email)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        post(&open, CONFIRM, &json!({"token":token}), 3).await.0,
        S::BAD_REQUEST
    );
    process_pending(&deployment, &mailer).await;
    assert_eq!(members(pool, &email).await, 0);
    for _ in 0..2 {
        assert_eq!(post(&open, START, &input, 3).await, accepted);
        assert_eq!(
            post(&open, CONFIRM, &json!({"token":latest()}), 3).await,
            accepted
        );
        process_pending(&deployment, &mailer).await;
        assert_eq!(members(pool, &email).await, 1);
    }
    assert_eq!(post(&open, START, &input, 4).await.0, S::TOO_MANY_REQUESTS);
    for source in 5..=20 {
        let mut next = input.clone();
        next["email"] = json!(format!("{}-{source}@example.org", &fresh[..20]));
        assert_eq!(post(&open, START, &next, source).await, accepted);
    }
    let mut blocked = input.clone();
    blocked["email"] = json!("limited@EXAMPLE.ORG");
    assert_eq!(
        post(&open, START, &blocked, 22).await.0,
        S::TOO_MANY_REQUESTS
    );
    for _ in 0..8 {
        assert_eq!(post(&open, START, &json!({}), 23).await.0, S::BAD_REQUEST);
    }
    assert_eq!(
        post(&open, START, &json!({}), 23).await.0,
        S::TOO_MANY_REQUESTS
    );
    sqlx::query("DELETE FROM company_signup_requests WHERE left(email,20)=$1")
        .bind(&fresh[..20])
        .execute(pool)
        .await
        .unwrap();
}
