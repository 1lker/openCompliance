use super::*;
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::Value;
use std::path::Path;
use tower::ServiceExt;

#[test]
fn sealed_credentials_are_bound_to_workspace_and_endpoint() {
    let secret = EncryptionSecret::from_bytes(&[42; 32]);
    let purpose = Purpose::ConnectorSetting;
    let sealed = secret
        .seal_for(purpose, &aad("one", "https://example.test"), b"synthetic")
        .unwrap();
    assert!(secret.can_open(purpose, &aad("one", "https://example.test"), &sealed));
    assert!(!secret.can_open(purpose, &aad("two", "https://example.test"), &sealed));
    assert!(!secret.can_open(purpose, &aad("one", "https://other.test"), &sealed));
    let member = Member::new("one", "operator", access::Role::Operator, &[]);
    let view = Settings {
        sealed_key: Some(sealed),
        ..Default::default()
    }
    .view(member);
    let value = json!(view.0);
    assert_eq!(value["hasKey"], true);
    assert!(value.get("apiKey").is_none() && value.get("sealedKey").is_none());
}

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";

#[tokio::test]
#[ignore = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn disabled_calls_are_logged_and_sources_are_workspace_scoped() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: access::AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let mut cookie = String::new();
    for id in [&other, &workspace] {
        let code =
            crate::members::codes::issue_code(&pool, id, "alex", access::Role::Operator, None)
                .await
                .unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/session")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"code":code}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
    }
    for (path, body) in [
        ("test", json!({})),
        ("policy", json!({"templateId":"example"})),
        ("answer", json!({"question":"Synthetic question"})),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("/api/ai-drafting/{path}"))
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let value: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(
            value,
            json!({"error":"drafting_not_configured","sources":[]})
        );
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id=$1
         AND kind IN ('ai_drafting_test_requested','ai_policy_draft_requested','ai_answer_requested')",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 3);
    sqlx::query(
        "INSERT INTO ai_drafting_library_answers(workspace_id,id,title,answer,approved)
        VALUES ($1,'1','Pending','Private',false),($2,'2','Other','Private',true)",
    )
    .bind(&workspace)
    .bind(&other)
    .execute(&pool)
    .await
    .unwrap();
    let mut db = pool.acquire().await.unwrap();
    assert!(
        matches!(sources::answers(&mut db,&workspace,"Private").await,Err(error) if error.is_not_found())
    );
    let records = sources::answers(&mut db, &other, "Private").await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(json!(records[0].source)["title"], "Other");
}

#[tokio::test]
async fn local_provider_uses_configured_path_model_and_no_implicit_credentials() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}/custom/v1", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut lines = reader.by_ref().lines();
        assert_eq!(
            lines.next().unwrap().unwrap(),
            "POST /custom/v1/chat/completions HTTP/1.1"
        );
        let mut length = None;
        for line in lines {
            let header = line.unwrap().to_ascii_lowercase();
            if header.is_empty() {
                break;
            }
            assert!(!header.starts_with("authorization:"));
            if let Some(value) = header.strip_prefix("content-length: ") {
                length = Some(value.parse::<usize>().unwrap());
            }
        }
        let mut body = vec![0; length.unwrap()];
        reader.read_exact(&mut body).unwrap();
        let request: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(request["model"], "synthetic-model");
        let reply = r#"{"choices":[{"message":{"content":"Sample answer"}}]}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            reply.len(),
            reply
        )
        .unwrap();
    });
    let settings = Settings {
        base_url,
        model: "synthetic-model".into(),
        enabled: true,
        ..Default::default()
    };
    let provider = ChatCompletions {
        settings: &settings,
        key: None,
    };
    assert_eq!(
        provider
            .complete("Use records", json!({"records":[]}))
            .await
            .unwrap(),
        "Sample answer"
    );
    server.join().unwrap();
}
