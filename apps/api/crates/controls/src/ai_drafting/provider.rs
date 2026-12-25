use super::Settings;
use crate::check_drafts::provider::chat_body;
use open_compliance_core::{
    AppError, ErrorCode,
    connector_response_limit::deployment_limit,
    errors,
    limits::{DRAFT_BASE_URL_BYTES, DRAFT_OUTPUT_CHARS},
    net_guard::{self, HttpGuardPolicy, PrivateOrigins},
    oidc_provider::MAX_RESPONSE_BYTES,
    secret_wipe::WipedString,
    validation::seen,
};
use serde_json::Value;
use std::{sync::LazyLock, time::Duration};
use url::Url;

// A full policy can take several minutes to generate before the first byte arrives.
const DRAFT_TIMEOUT: Duration = Duration::from_secs(180);

/// The model addresses inside the operator's own network, read from the server's environment once.
static PRIVATE_ORIGINS: LazyLock<PrivateOrigins> = LazyLock::new(PrivateOrigins::from_env);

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
    let url = match PRIVATE_ORIGINS.admitted(base) {
        Some(url) => url,
        None => net_guard::parse_and_validate_http_url(base, policy(secure))
            .map_err(|_| errors::invalid())?,
    };
    if base.len() > DRAFT_BASE_URL_BYTES || url.query().is_some() {
        return Err(errors::invalid());
    }
    Ok(url)
}

impl ChatCompletions<'_> {
    pub(super) async fn complete(
        &self,
        instructions: &str,
        input: &str,
    ) -> Result<String, AppError> {
        let mut url = endpoint(&self.settings.base_url, self.secure)?;
        url.path_segments_mut()
            .map_err(|_| errors::invalid())?
            .pop_if_empty()
            .extend(["chat", "completions"]);
        let target = match PRIVATE_ORIGINS.admitted(url.as_str()) {
            Some(url) => PrivateOrigins::resolve(url).await,
            None => {
                net_guard::resolve_and_validate_http_url(url.as_str(), policy(self.secure)).await
            }
        }
        .map_err(|_| unavailable())?;
        let client = target.build_client().map_err(|_| unavailable())?;
        let bytes = chat_body(
            client.post(target.into_url()).timeout(DRAFT_TIMEOUT),
            &self.settings.model,
            self.key.as_ref().map(WipedString::as_str),
            instructions,
            input,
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
        .map(seen)
        .ok_or_else(unavailable)?;
    let text = text.trim();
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
        assert!(provider.complete("Check", "{}").await.is_err());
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
        // What the answer holds that is not shown is taken out first.
        let hidden = |text: &str| json!({"choices":[{"message":{"content":text}}]}).to_string();
        let split = hidden("Bearer syn\u{200b}thetic");
        assert!(extract(split.as_bytes(), Some(&key)).is_err());
        let tagged = hidden("Yes.\u{e0053}\u{e0065}\u{e0063}\u{e0072}\u{e0065}\u{e0074}");
        assert_eq!(extract(tagged.as_bytes(), Some(&key)).unwrap(), "Yes.");
        // What shapes the letter or picture beside it stays: a Persian, a Sinhala and a Japanese
        // name, a heart, a key and a family.
        for shown in [
            "\u{639}\u{644}\u{6cc}\u{200c}\u{631}\u{636}\u{627}",
            "\u{dc1}\u{dca}\u{200d}\u{dbb}\u{dd3}",
            "\u{845b}\u{e0100}",
            "\u{2764}\u{fe0f}\u{200d}\u{1f525}",
            "1\u{fe0f}\u{20e3}",
            "\u{1f469}\u{1f3fd}\u{200d}\u{1f4bb}",
        ] {
            assert_eq!(seen(shown), shown);
        }
        // Beside other letters, or twice in a row, nobody sees it.
        assert_eq!(seen("a\u{200c}b\u{200d}\u{fe0f}c\u{e0100}"), "abc");
        assert_eq!(
            seen("\u{2764}\u{fe0f}\u{fe0f}\u{e0101}"),
            "\u{2764}\u{fe0f}"
        );
    }
}
