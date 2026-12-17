use std::{env, net::IpAddr, time::Duration};

use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};

use crate::oidc_provider::{CONNECT_TIMEOUT, MAX_RESPONSE_BYTES, REQUEST_TIMEOUT};

const URL_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL_URL";
const MODEL_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL";
const TOKEN_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL_TOKEN";
const TIMEOUT_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL_TIMEOUT_SECONDS";

// The bundled HTTPS proxy waits 60 seconds for a check draft response.
const MAX_TIMEOUT_SECONDS: u64 = 60;

/// Answers a prompt in tests without a network.
#[cfg(any(test, feature = "test-support"))]
pub(crate) type FakeResponder =
    std::sync::Arc<dyn Fn(&str) -> Result<Completion, Error> + Send + Sync>;

/// A model provider the operator configured explicitly. With no provider the
/// feature reports that drafting is not set up and every check flow is unchanged.
#[derive(Clone)]
pub enum Provider {
    Http(HttpProvider),
    #[cfg(any(test, feature = "test-support"))]
    Fake(FakeResponder),
}

#[derive(Clone)]
pub struct HttpProvider {
    client: Client,
    endpoint: Url,
    model: String,
    token: Option<String>,
}

/// The operator's model provider configuration, read from the environment.
struct Settings<'a> {
    url: &'a str,
    model: &'a str,
    token: Option<String>,
    /// Longest time one model call may take, connection included.
    timeout: Duration,
}

#[derive(Debug)]
pub struct ConfigurationError;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    Timeout,
    InvalidResponse,
}

#[derive(Debug, Deserialize)]
pub struct Completion {
    pub model: String,
    pub content: String,
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: [ChatMessage<'a>; 2],
    stream: bool,
}

#[derive(Serialize)]
struct ChatMessage<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Deserialize)]
struct ChatResponse {
    model: String,
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: ChoiceMessage,
}

#[derive(Deserialize)]
struct ChoiceMessage {
    content: String,
}

impl Provider {
    /// Reads the provider from the process environment. Unset means disabled;
    /// a partial or unsafe configuration is an error the caller logs.
    pub fn from_env() -> Result<Option<Self>, ConfigurationError> {
        let url = env::var(URL_VARIABLE).ok();
        let model = env::var(MODEL_VARIABLE).ok();
        let token = env::var(TOKEN_VARIABLE).ok();
        let timeout = env::var(TIMEOUT_VARIABLE).ok();
        match (url, model) {
            (None, None) if token.is_none() && timeout.is_none() => Ok(None),
            (Some(url), Some(model)) => HttpProvider::new(Settings {
                url: &url,
                model: &model,
                token,
                timeout: request_timeout(timeout.as_deref())?,
            })
            .map(|provider| Some(Self::Http(provider))),
            _ => Err(ConfigurationError),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn http_fixture(
        url: &str,
        model: &str,
        token: Option<&str>,
    ) -> Result<Self, ConfigurationError> {
        HttpProvider::new(Settings {
            url,
            model,
            token: token.map(str::to_owned),
            timeout: REQUEST_TIMEOUT,
        })
        .map(Self::Http)
    }

    pub(crate) async fn complete(&self, system: &str, prompt: &str) -> Result<Completion, Error> {
        match self {
            Self::Http(provider) => provider.complete(system, prompt).await,
            #[cfg(any(test, feature = "test-support"))]
            Self::Fake(respond) => respond(prompt),
        }
    }
}

/// Whole seconds a model call may take; unset means the sign-in client's request limit.
fn request_timeout(value: Option<&str>) -> Result<Duration, ConfigurationError> {
    let Some(value) = value else {
        return Ok(REQUEST_TIMEOUT);
    };
    let seconds = value
        .parse::<u64>()
        .ok()
        .filter(|seconds| *seconds > 0)
        .ok_or(ConfigurationError)?;
    if seconds > MAX_TIMEOUT_SECONDS {
        tracing::warn!(
            "Capping {TIMEOUT_VARIABLE} at {MAX_TIMEOUT_SECONDS} seconds for the HTTPS proxy"
        );
    }
    Ok(Duration::from_secs(seconds.min(MAX_TIMEOUT_SECONDS)))
}

impl HttpProvider {
    fn new(settings: Settings<'_>) -> Result<Self, ConfigurationError> {
        let Settings {
            url,
            model,
            token,
            timeout,
        } = settings;
        let base = Url::parse(url).map_err(|_| ConfigurationError)?;
        let loopback = match base.host() {
            Some(url::Host::Ipv4(address)) => IpAddr::V4(address).is_loopback(),
            Some(url::Host::Ipv6(address)) => IpAddr::V6(address).is_loopback(),
            Some(url::Host::Domain(name)) => name == "localhost",
            None => false,
        };
        let secure = match base.scheme() {
            "https" => true,
            "http" => loopback,
            _ => false,
        };
        let model = model.trim();
        if !secure
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || model.is_empty()
            || model.chars().any(char::is_control)
            || token
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
        {
            return Err(ConfigurationError);
        }
        let path = base.path().trim_end_matches('/');
        let mut endpoint = base.clone();
        endpoint.set_path(&format!("{path}/chat/completions"));
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(timeout)
            .build()
            .map_err(|_| ConfigurationError)?;
        Ok(Self {
            client,
            endpoint,
            model: model.to_owned(),
            token,
        })
    }

    async fn complete(&self, system: &str, prompt: &str) -> Result<Completion, Error> {
        let body = chat_body(
            self.client.post(self.endpoint.clone()),
            &self.model,
            self.token.as_deref(),
            system,
            prompt,
            MAX_RESPONSE_BYTES,
        )
        .await?;
        let parsed: ChatResponse =
            serde_json::from_slice(&body).map_err(|_| Error::InvalidResponse)?;
        let content = parsed
            .choices
            .into_iter()
            .next()
            .map(|choice| choice.message.content)
            .ok_or(Error::InvalidResponse)?;
        let model = if parsed.model.trim().is_empty() {
            self.model.clone()
        } else {
            parsed.model
        };
        Ok(Completion { model, content })
    }
}

/// Shared chat transport. The caller supplies a request pinned to its own trust policy.
pub(crate) async fn chat_body(
    request: reqwest::RequestBuilder,
    model: &str,
    token: Option<&str>,
    system: &str,
    prompt: &str,
    limit: usize,
) -> Result<Vec<u8>, Error> {
    use open_compliance_core::connector_response_limit::{
        BodyReadError, read_response_body_with_limit,
    };
    let mut request = request.json(&ChatRequest {
        model,
        messages: [
            ChatMessage {
                role: "system",
                content: system,
            },
            ChatMessage {
                role: "user",
                content: prompt,
            },
        ],
        stream: false,
    });
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.map_err(transport_error)?;
    if !response.status().is_success() {
        return Err(Error::Unavailable);
    }
    read_response_body_with_limit(response, None, Some(limit.min(MAX_RESPONSE_BYTES)))
        .await
        .map_err(|e| match e {
            BodyReadError::TooLarge => Error::InvalidResponse,
            BodyReadError::TimedOut => Error::Timeout,
            BodyReadError::Transport => Error::Unavailable,
        })
}

fn transport_error(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        Error::Timeout
    } else {
        Error::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Error, HttpProvider, REQUEST_TIMEOUT, Settings, request_timeout};

    fn provider(url: &str, model: &str, token: Option<&str>) -> Result<HttpProvider, ()> {
        HttpProvider::new(Settings {
            url,
            model,
            token: token.map(str::to_owned),
            timeout: REQUEST_TIMEOUT,
        })
        .map_err(|_| ())
    }

    #[test]
    fn accepts_loopback_http_and_remote_https_only() {
        assert!(provider("http://127.0.0.1:11434/v1", "llama3.1", None).is_ok());
        assert!(provider("http://localhost:11434/v1", "llama3.1", None).is_ok());
        assert!(provider("https://models.example.test/v1", "model", Some("token")).is_ok());
        assert!(provider("http://models.example.test/v1", "model", None).is_err());
        assert!(provider("https://user:secret@models.example.test/v1", "model", None).is_err());
        assert!(provider("https://models.example.test/v1", " ", None).is_err());
        assert!(provider("file:///tmp/model", "model", None).is_err());
    }

    #[test]
    fn appends_the_chat_completions_path() {
        let provider = provider("http://127.0.0.1:11434/v1/", "llama3.1", None).unwrap();
        assert_eq!(
            provider.endpoint.as_str(),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
    }

    #[test]
    fn model_timeout_defaults_to_the_sign_in_limit_and_refuses_unusable_values() {
        assert_eq!(request_timeout(None).unwrap(), REQUEST_TIMEOUT);
        assert_eq!(
            request_timeout(Some("45")).unwrap(),
            Duration::from_secs(45)
        );
        for value in ["60", "61", "180"] {
            assert_eq!(
                request_timeout(Some(value)).unwrap(),
                Duration::from_secs(60)
            );
        }
        for value in ["", "0", "-5", "1.5", "ten", " 30"] {
            assert!(request_timeout(Some(value)).is_err(), "{value:?}");
        }
    }

    #[tokio::test]
    async fn a_model_that_never_answers_times_out_at_the_configured_limit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let held = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            drop(socket);
        });
        let timeout = Duration::from_millis(50);
        let provider = HttpProvider::new(Settings {
            url: &url,
            model: "llama3.1",
            token: None,
            timeout,
        })
        .unwrap();
        let started = Instant::now();
        assert_eq!(
            provider.complete("system", "prompt").await.unwrap_err(),
            Error::Timeout
        );
        assert!(started.elapsed() < REQUEST_TIMEOUT);
        held.abort();
    }
}
