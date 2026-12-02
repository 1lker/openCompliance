use axum::{
    Json, Router,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::*;

#[test]
fn requires_literal_loopback_and_a_local_model_name() {
    for endpoint in ["http://127.0.0.1:11434", "http://[::1]:11434/"] {
        assert!(Provider::new(endpoint, "fixture:latest", TIMEOUT).is_ok());
    }
    for endpoint in [
        "http://localhost:11434",
        "http://2130706433:11434",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:11434/api/generate",
        "http://user@127.0.0.1:11434",
        "http://0.0.0.0:11434",
        "http://192.0.2.1:11434",
        "https://127.0.0.1:11434",
    ] {
        assert!(
            Provider::new(endpoint, "fixture:latest", TIMEOUT).is_err(),
            "{endpoint}"
        );
    }
    for model in [
        "",
        "fixture:cloud",
        "fixture:20b-cloud",
        "registry.example/fixture",
    ] {
        assert!(
            Provider::new("http://127.0.0.1:11434", model, TIMEOUT).is_err(),
            "{model}"
        );
    }
}

#[tokio::test]
async fn local_provider_requires_complete_matching_bounded_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/api/generate",
            post(|Json(input): Json<Value>| async move {
                assert_eq!(input["model"], "fixture:latest");
                assert_eq!(input["stream"], false);
                assert_eq!(input["options"]["num_predict"], 192);
                match input["prompt"].as_str().unwrap() {
                    "redirect" => {
                        (StatusCode::FOUND, [(header::LOCATION, "/anything")]).into_response()
                    }
                    "large" => "x".repeat(MAX_RESPONSE_BYTES + 1).into_response(),
                    "slow" => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        StatusCode::OK.into_response()
                    }
                    "other model" => Json(json!({
                        "model":"other:latest", "done":true, "response":"Unrelated"
                    }))
                    .into_response(),
                    "incomplete" => Json(json!({
                        "model":"fixture:latest", "done":false, "response":"Unfinished"
                    }))
                    .into_response(),
                    _ => Json(json!({
                        "model":"fixture", "done":true, "response":" What evidence is missing? "
                    }))
                    .into_response(),
                }
            }),
        )
        .route(
            "/anything",
            axum::routing::any(|| async {
                Json(json!({"model":"fixture:latest","done":true,"response":"Unexpected redirect"}))
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let provider = Provider::new(
        &format!("http://{address}"),
        "fixture:latest",
        Duration::from_millis(800),
    )
    .unwrap();
    let generated = provider.generate("success").await.unwrap();
    assert_eq!(generated.model, "fixture");
    assert_eq!(generated.text, "What evidence is missing?");
    for prompt in ["large", "other model", "incomplete"] {
        assert!(
            matches!(provider.generate(prompt).await, Err(Error::InvalidResponse)),
            "{prompt}"
        );
    }
    assert!(matches!(
        provider.generate("redirect").await,
        Err(Error::Unavailable)
    ));
    assert!(matches!(
        provider.generate("slow").await,
        Err(Error::Timeout)
    ));
    server.abort();
}
