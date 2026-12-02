use std::{env, net::SocketAddr, time::Duration};

use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};

pub(crate) const MAX_TEXT_BYTES: usize = 2_048;
pub(crate) const MAX_PROMPT_BYTES: usize = 4_096;
const MAX_RESPONSE_BYTES: usize = 16_384;
const MAX_MODEL_BYTES: usize = 128;
const TIMEOUT: Duration = Duration::from_secs(25);

#[derive(Clone)]
pub(crate) struct Provider {
    client: Client,
    endpoint: Url,
    model: String,
}

#[derive(Debug)]
pub(crate) struct ConfigurationError;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Unavailable,
    Timeout,
    InvalidResponse,
}

#[derive(Serialize)]
struct Generate<'a> {
    model: &'a str,
    prompt: &'a str,
    stream: bool,
    options: Options,
}

#[derive(Serialize)]
struct Options {
    num_predict: u16,
}

pub(crate) struct Completion {
    pub(crate) model: String,
    pub(crate) text: String,
}

#[derive(Deserialize)]
struct Generated {
    model: String,
    response: String,
    done: bool,
    done_reason: Option<String>,
}

impl Provider {
    pub(crate) fn from_env() -> Result<Option<Self>, ConfigurationError> {
        match (
            env::var_os("OPEN_COMPLIANCE_OLLAMA_URL"),
            env::var_os("OPEN_COMPLIANCE_OLLAMA_MODEL"),
        ) {
            (None, None) => Ok(None),
            (Some(url), Some(model)) => Self::new(
                url.to_str().ok_or(ConfigurationError)?,
                model.to_str().ok_or(ConfigurationError)?,
                TIMEOUT,
            )
            .map(Some),
            _ => Err(ConfigurationError),
        }
    }

    fn new(url: &str, model: &str, timeout: Duration) -> Result<Self, ConfigurationError> {
        let authority = url.strip_prefix("http://").ok_or(ConfigurationError)?;
        let address: SocketAddr = authority
            .strip_suffix('/')
            .unwrap_or(authority)
            .parse()
            .map_err(|_| ConfigurationError)?;
        if !address.ip().is_loopback()
            || address.port() == 0
            || model.is_empty()
            || model.len() > MAX_MODEL_BYTES
            || model.to_ascii_lowercase().contains("cloud")
            || !model
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
        {
            return Err(ConfigurationError);
        }
        let endpoint = Url::parse(&format!("http://{address}/api/generate"))
            .map_err(|_| ConfigurationError)?;
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(2))
            .timeout(timeout)
            .build()
            .map_err(|_| ConfigurationError)?;
        Ok(Self {
            client,
            endpoint,
            model: model.to_owned(),
        })
    }

    pub(crate) fn model(&self) -> &str {
        &self.model
    }

    pub(crate) async fn generate(&self, prompt: &str) -> Result<Completion, Error> {
        if prompt.is_empty() || prompt.len() > MAX_PROMPT_BYTES {
            return Err(Error::InvalidResponse);
        }
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .json(&Generate {
                model: &self.model,
                prompt,
                stream: false,
                options: Options { num_predict: 192 },
            })
            .send()
            .await
            .map_err(transport_error)?;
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
        let generated: Generated =
            serde_json::from_slice(&body).map_err(|_| Error::InvalidResponse)?;
        let reported_model = generated
            .model
            .strip_suffix(":latest")
            .unwrap_or(&generated.model);
        let configured_model = self.model.strip_suffix(":latest").unwrap_or(&self.model);
        if !generated.done
            || generated.done_reason.as_deref() == Some("length")
            || generated.model.len() > MAX_MODEL_BYTES
            || reported_model != configured_model
        {
            return Err(Error::InvalidResponse);
        }
        Ok(Completion {
            model: generated.model,
            text: {
                let text = generated.response.trim();
                if !valid_text(text) {
                    return Err(Error::InvalidResponse);
                }
                text.to_owned()
            },
        })
    }

    #[cfg(test)]
    pub(crate) fn fixture(address: SocketAddr) -> Self {
        Self::new(&format!("http://{address}"), "fixture:latest", TIMEOUT).unwrap()
    }
}

pub(crate) fn valid_text(text: &str) -> bool {
    !text.trim().is_empty()
        && text.len() <= MAX_TEXT_BYTES
        && !text
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\t'))
}

fn transport_error(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        Error::Timeout
    } else {
        Error::Unavailable
    }
}

#[cfg(test)]
mod tests;
