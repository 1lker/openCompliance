use std::{net::IpAddr, time::Duration};

use open_compliance_core::validation::seen;
use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};

use crate::{
    config,
    http_defaults::{CONNECT_TIMEOUT, REQUEST_TIMEOUT},
    oidc_provider::MAX_RESPONSE_BYTES,
};

const URL_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL_URL";
const MODEL_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL";
const TOKEN_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL_TOKEN";
const TIMEOUT_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL_TIMEOUT_SECONDS";

/// Answers a prompt in tests without a network.
#[cfg(any(test, feature = "test-support"))]
pub(crate) type FakeResponder =
    std::sync::Arc<dyn Fn(&str) -> Result<Completion, Error> + Send + Sync>;

/// A model provider the operator configured explicitly. With no provider the
/// feature reports that drafting is not set up and every check flow is unchanged.
#[derive(Clone)]
pub enum Provider {
    Http(HttpProvider),
    /// The environment names a model the server refuses (incomplete or unsafe settings).
    Misconfigured,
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
        let url = config::environment(URL_VARIABLE);
        let model = config::environment(MODEL_VARIABLE);
        let token = config::environment(TOKEN_VARIABLE);
        let timeout = config::environment(TIMEOUT_VARIABLE);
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
            Self::Misconfigured => Err(Error::Unavailable),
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
    value
        .parse::<u64>()
        .ok()
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .ok_or(ConfigurationError)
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
            .map(|choice| seen(&choice.message.content))
            .ok_or(Error::InvalidResponse)?;
        let model = if parsed.model.trim().is_empty() {
            self.model.clone()
        } else {
            parsed.model
        };
        Ok(Completion { model, content })
    }
}

/// Shared chat transport. The caller supplies a request pinned to its own trust policy. Of the
/// prompt the model gets what a reader of it sees.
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
    let prompt = seen(prompt);
    let mut request = request.json(&ChatRequest {
        model,
        messages: [
            ChatMessage {
                role: "system",
                content: system,
            },
            ChatMessage {
                role: "user",
                content: &prompt,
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
    use std::time::Duration;

    use super::{REQUEST_TIMEOUT, request_timeout};

    #[test]
    fn model_timeout_defaults_to_the_sign_in_limit_and_refuses_unusable_values() {
        assert_eq!(request_timeout(None).unwrap(), REQUEST_TIMEOUT);
        assert_eq!(
            request_timeout(Some("45")).unwrap(),
            Duration::from_secs(45)
        );
        for value in ["", "0", "-5", "1.5", "ten", " 30"] {
            assert!(request_timeout(Some(value)).is_err(), "{value:?}");
        }
    }
}
