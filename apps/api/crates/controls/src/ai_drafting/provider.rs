use super::Settings;
use crate::check_drafts::provider::chat_body;
use open_compliance_core::{
    AppError, ErrorCode,
    connector_response_limit::deployment_limit,
    errors,
    limits::{DRAFT_BASE_URL_BYTES, DRAFT_OUTPUT_CHARS},
    net_guard::{self, HttpGuardPolicy},
    oidc_provider::MAX_RESPONSE_BYTES,
    secret_wipe::WipedString,
};
use serde_json::Value;
use std::time::Duration;
use url::Url;

// A full policy can take several minutes to generate before the first byte arrives.
const DRAFT_TIMEOUT: Duration = Duration::from_secs(180);

pub(super) struct ChatCompletions<'a> {
    pub settings: &'a Settings,
    pub key: Option<WipedString>,
    pub secure: bool,
}

fn unavailable() -> AppError {
    AppError::service_unavailable(ErrorCode::DraftUnavailable)
}

fn policy(secure: bool) -> HttpGuardPolicy {
    HttpGuardPolicy {
        allow_loopback: !secure,
    }
}

pub(super) fn endpoint(base: &str, secure: bool) -> Result<Url, AppError> {
    let url = net_guard::parse_and_validate_http_url(base, policy(secure))
        .map_err(|_| errors::invalid())?;
    if base.len() > DRAFT_BASE_URL_BYTES || url.query().is_some() {
        return Err(errors::invalid());
    }
    Ok(url)
}

impl ChatCompletions<'_> {
    pub(super) async fn complete(
        &self,
        instructions: &str,
        input: Value,
    ) -> Result<String, AppError> {
        let mut url = endpoint(&self.settings.base_url, self.secure)?;
        url.path_segments_mut()
            .map_err(|_| errors::invalid())?
            .pop_if_empty()
            .extend(["chat", "completions"]);
        let target = net_guard::resolve_and_validate_http_url(url.as_str(), policy(self.secure))
            .await
            .map_err(|_| unavailable())?;
        let client = target.build_client().map_err(|_| unavailable())?;
        let bytes = chat_body(
            client.post(target.into_url()).timeout(DRAFT_TIMEOUT),
            &self.settings.model,
            self.key.as_ref().map(WipedString::as_str),
            instructions,
            &input.to_string(),
            deployment_limit().unwrap_or(MAX_RESPONSE_BYTES),
        )
        .await
        .map_err(|_| unavailable())?;
        extract(&bytes, self.key.as_ref())
    }
}

fn extract(bytes: &[u8], key: Option<&WipedString>) -> Result<String, AppError> {
    let body: Value = serde_json::from_slice(bytes).map_err(|_| unavailable())?;
    let text = body
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or_else(unavailable)?
        .trim();
    if text.is_empty()
        || text.chars().count() > DRAFT_OUTPUT_CHARS
        || key.is_some_and(|k| text.contains(k.as_str()))
    {
        return Err(unavailable());
    }
    Ok(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn refuses_oversized_replies_even_when_the_completion_is_short() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let settings = Settings {
            base_url: format!("http://{}", listener.local_addr().unwrap()),

            ..Default::default()
        };
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).unwrap() > 0);
            let reply =
                json!({"choices":[{"message":{"content":"OK"}}],"padding":"x".repeat(MAX_RESPONSE_BYTES)})
                    .to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{reply}"
            );
        });
        let provider = ChatCompletions {
            settings: &settings,
            secure: false,
            key: None,
        };
        assert!(provider.complete("Check", json!({})).await.is_err());
        server.join().unwrap();
    }

    #[test]
    fn rejects_embedded_credentials_and_provider_echo() {
        for base in [
            "file:///tmp",
            "https://user@host/v1",
            "https://host/?token=x",
            "http://host/#key",
        ] {
            assert!(endpoint(base, false).is_err());
        }
        let key = WipedString::new("synthetic".into());
        let response = br#"{"choices":[{"message":{"content":"Bearer synthetic"}}]}"#;
        assert!(extract(response, Some(&key)).is_err());
        assert!(extract(br#"{"error":"internal details"}"#, None).is_err());
    }

    #[test]
    fn only_insecure_development_allows_loopback() {
        for host in ["127.0.0.1", "[::1]", "localhost"] {
            for scheme in ["https", "http"] {
                let url = format!("{scheme}://{host}/v1");
                assert!(endpoint(&url, true).is_err());
                assert!(endpoint(&url, false).is_ok());
            }
        }
        for host in [
            "10.0.0.1",
            "172.18.0.3",
            "192.168.1.1",
            "[::ffff:192.168.1.1]",
            "169.254.169.254",
            "100.100.100.200",
            "[fe80::1]",
            "[fd00:ec2::254]",
            "[64:ff9b::a9fe:a9fe]",
        ] {
            for secure in [false, true] {
                for scheme in ["https", "http"] {
                    assert!(endpoint(&format!("{scheme}://{host}"), secure).is_err());
                }
            }
        }
        assert!(endpoint("http://models.example.org", false).is_err());
        assert!(endpoint("https://models.example.org", true).is_ok());
    }
}
