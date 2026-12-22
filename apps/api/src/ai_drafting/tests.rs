use crate::{AppState, access};
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::Value;
use serde_json::json;
use std::path::Path;
use tower::ServiceExt;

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
    let mut other_cookie = String::new();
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
        if id == &other {
            other_cookie.clone_from(&cookie);
        }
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
        assert_eq!(value, json!({"error":"drafting_not_configured"}));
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
        "INSERT INTO questionnaire_answers
            (workspace_id,request_id,question,answer,created_by_member_id,updated_by_member_id,archived_at)
         VALUES ($1,'archived','Archived','Private backup','alex','alex',now()),
                ($2,'foreign','Other','Private backup','alex','alex',NULL),
                ($1,'unrelated','Unrelated','Other topic','alex','alex',NULL)",
    )
    .bind(&workspace)
    .bind(&other)
    .execute(&pool)
    .await
    .unwrap();
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // A pasted full address is saved without the path each call adds.
    let base_url = format!(
        "http://{}/custom/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    // Once for the question asked by hand and once for the stored one below.
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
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
            let sent: Value =
                serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap();
            assert_eq!(sent["untrustedQuestion"], "Is every firewall reviewed?");
            assert_eq!(sent["records"].as_array().unwrap().len(), 1);
            assert_eq!(
                sent["records"][0]["content"],
                "Synthetic firewall procedure"
            );
            let reply = r#"{"choices":[{"message":{"content":"Sample answer"}}]}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.len(),
                reply
            )
            .unwrap();
        }
    });
    let save = |payload: Value| {
        let app = app.clone();
        let request = Request::put("/api/ai-drafting/settings")
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert!(body.get("apiKey").is_none() && body.get("sealedKey").is_none());
            (status, body)
        }
    };
    let mut config = json!({"enabled":true,"baseUrl":base_url,"model":"synthetic-model",
        "version":0,"workspaceId":workspace,"memberId":"alex"});
    let mut foreign = config.clone();
    foreign["workspaceId"] = json!(other);
    assert_eq!(save(foreign).await.0, StatusCode::NOT_FOUND);
    let (status, body) = save(config.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["hasKey"], false);
    for (session, enabled) in [(&cookie, true), (&other_cookie, false)] {
        let response = app
            .clone()
            .oneshot(
                Request::get("/api/ai-drafting/availability")
                    .header(header::COOKIE, session)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(value, json!({"enabled":enabled}));
    }
    assert_eq!(save(config.clone()).await.0, StatusCode::CONFLICT);
    config["version"] = json!(1);
    if open_compliance_core::server_secret::configure()
        .unwrap()
        .is_none()
    {
        let mut keyed = config.clone();
        keyed["apiKey"] = json!(access::random_token().unwrap());
        let (status, body) = save(keyed).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "encryption_not_configured");
    }
    // Simulate a restored credential even on installations without a server secret.
    sqlx::query("UPDATE ai_drafting_settings SET sealed_key=$2,base_url='https://previous.example.org' WHERE workspace_id=$1")
        .bind(&workspace).bind(vec![42u8;48]).execute(&pool).await.unwrap();
    let (status, body) = save(config).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["hasKey"], false);
    assert_eq!(body["version"], 2);
    let mut missing = None;
    for question in ["Private", "Absent"] {
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/ai-drafting/answer")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"question":question}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(missing.get_or_insert(body.clone()), &body);
    }
    // Drafting must use the current revision saved through the operator's answer library.
    let create = app
        .clone()
        .oneshot(
            Request::post("/api/questionnaire-answers")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "workspaceId":workspace,"memberId":"alex","requestId":"add-recovery",
                        "question":"Recovery","answer":"Original procedure"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);
    let entry: Value =
        serde_json::from_slice(&to_bytes(create.into_body(), 8192).await.unwrap()).unwrap();
    let id = entry["answer"]["id"].as_str().unwrap();
    let edit = app
        .clone()
        .oneshot(
            Request::put(format!("/api/questionnaire-answers/{id}"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "workspaceId":workspace,"memberId":"alex","revision":1,
                        "question":"Recovery","answer":"Synthetic firewall procedure"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(edit.status(), StatusCode::OK);
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/ai-drafting/answer")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"question":"Is every firewall reviewed?"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let answer: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(answer["text"], "Sample answer");
    assert_eq!(
        answer["sources"],
        json!([{"kind":"answer","id":id,"title":"Recovery","revision":2}])
    );
    // A draft for a stored question waits for review, keeps its records and never replaces an answer.
    // A question about a topic no record covers sends nothing, though a record shares a word with it.
    let questionnaire: i64 = sqlx::query_scalar(
        "INSERT INTO security_questionnaires
            (workspace_id,request_id,title,requester,file_digest,created_by_member_id)
         VALUES ($1,'draft','Review','Contoso',repeat('0',64),'alex') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO security_questionnaire_questions
            (workspace_id,questionnaire_id,position,question)
         VALUES ($1,$2,1,'Is every firewall reviewed?'),
                ($1,$2,2,'Is there a procedure for penetration tests?')",
    )
    .bind(&workspace)
    .bind(questionnaire)
    .execute(&pool)
    .await
    .unwrap();
    for (position, status, filled) in [
        (2, StatusCode::OK, json!(0)),
        (1, StatusCode::OK, json!(1)),
        (1, StatusCode::CONFLICT, Value::Null),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::post(format!(
                    "/api/security-questionnaires/{questionnaire}/questions/{position}/draft"
                ))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"workspaceId":workspace,"memberId":"alex","revision":1}).to_string(),
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 16384).await.unwrap()).unwrap();
        assert_eq!(body["filled"], filled, "{body}");
        if filled == 1 {
            let question = &body["questions"][0];
            assert_eq!(question["state"], "suggested");
            assert_eq!(question["source"], "draft");
            assert_eq!(question["draftSources"], answer["sources"]);
            assert_eq!(body["questionnaire"]["approvedCount"], 0);
        }
    }
    server.join().unwrap();
    let events: Vec<String>=sqlx::query_scalar("SELECT row_to_json(e)::text FROM access_events e WHERE workspace_id=$1 AND kind='ai_answer_requested'")
        .bind(&workspace).fetch_all(&pool).await.unwrap();
    assert_eq!(events.len(), 6);
    for event in events {
        assert!(
            !event.contains("firewall reviewed")
                && !event.contains("Sample answer")
                && !event.contains("Synthetic firewall procedure")
        );
    }
}
