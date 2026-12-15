use super::*;
use serde_json::Value;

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
        allow_local: true,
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
