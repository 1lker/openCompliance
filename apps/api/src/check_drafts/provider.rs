use std::{env, net::IpAddr};

use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};

use crate::oidc_provider::{CONNECT_TIMEOUT, MAX_RESPONSE_BYTES, REQUEST_TIMEOUT};

const URL_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL_URL";
const MODEL_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL";
const TOKEN_VARIABLE: &str = "OPEN_COMPLIANCE_DRAFT_MODEL_TOKEN";

/// Answers a prompt in tests without a network.
#[cfg(test)]
pub(crate) type FakeResponder =
    std::sync::Arc<dyn Fn(&str) -> Result<Completion, Error> + Send + Sync>;

/// A model provider the operator configured explicitly. With no provider the
/// feature reports that drafting is not set up and every check flow is unchanged.
#[derive(Clone)]
pub(crate) enum Provider {
    Http(HttpProvider),
    #[cfg(test)]
    Fake(FakeResponder),
}

#[derive(Clone)]
pub(crate) struct HttpProvider {
    client: Client,
    endpoint: Url,
    model: String,
    token: Option<String>,
}

#[derive(Debug)]
pub(crate) struct ConfigurationError;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Unavailable,
    Timeout,
    InvalidResponse,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Completion {
    pub(crate) model: String,
    pub(crate) content: String,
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
    pub(crate) fn from_env() -> Result<Option<Self>, ConfigurationError> {
        let url = env::var(URL_VARIABLE).ok();
        let model = env::var(MODEL_VARIABLE).ok();
        let token = env::var(TOKEN_VARIABLE).ok();
        match (url, model) {
            (None, None) if token.is_none() => Ok(None),
            (Some(url), Some(model)) => {
                HttpProvider::new(&url, &model, token).map(|provider| Some(Self::Http(provider)))
            }
            _ => Err(ConfigurationError),
        }
    }

    pub(crate) async fn complete(&self, system: &str, prompt: &str) -> Result<Completion, Error> {
        match self {
            Self::Http(provider) => provider.complete(system, prompt).await,
            #[cfg(test)]
            Self::Fake(respond) => respond(prompt),
        }
    }
}

impl HttpProvider {
    fn new(url: &str, model: &str, token: Option<String>) -> Result<Self, ConfigurationError> {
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
            .timeout(REQUEST_TIMEOUT)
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
        let mut request = self.client.post(self.endpoint.clone()).json(&ChatRequest {
            model: &self.model,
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
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let mut response = request.send().await.map_err(transport_error)?;
        if !response.status().is_success() {
            return Err(Error::Unavailable);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(Error::InvalidResponse);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
                return Err(Error::InvalidResponse);
            }
            body.extend_from_slice(&chunk);
        }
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

fn transport_error(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        Error::Timeout
    } else {
        Error::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::HttpProvider;

    #[test]
    fn accepts_loopback_http_and_remote_https_only() {
        assert!(HttpProvider::new("http://127.0.0.1:11434/v1", "llama3.1", None).is_ok());
        assert!(HttpProvider::new("http://localhost:11434/v1", "llama3.1", None).is_ok());
        assert!(
            HttpProvider::new(
                "https://models.example.test/v1",
                "model",
                Some("token".into())
            )
            .is_ok()
        );
        assert!(HttpProvider::new("http://models.example.test/v1", "model", None).is_err());
        assert!(
            HttpProvider::new("https://user:secret@models.example.test/v1", "model", None).is_err()
        );
        assert!(HttpProvider::new("https://models.example.test/v1", " ", None).is_err());
        assert!(HttpProvider::new("file:///tmp/model", "model", None).is_err());
    }

    #[test]
    fn appends_the_chat_completions_path() {
        let provider = HttpProvider::new("http://127.0.0.1:11434/v1/", "llama3.1", None).unwrap();
        assert_eq!(
            provider.endpoint.as_str(),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
    }
}
