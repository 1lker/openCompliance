use std::{net::IpAddr, time::Duration};

use open_compliance_core::{AppError, ErrorCode, errors, secret_wipe::WipedString};
use serde_json::{Value, json};
use url::Url;

use super::Settings;

pub(super) trait Provider {
    async fn complete(&self, instructions: &str, input: Value) -> Result<String, AppError>;
}

pub(super) struct ChatCompletions<'a> {
    pub settings: &'a Settings,
    pub key: Option<WipedString>,
}

fn unavailable() -> AppError {
    AppError::service_unavailable(ErrorCode::DraftUnavailable)
}

fn local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_private(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local(),
    }
}

pub(super) fn endpoint(base: &str) -> Result<Url, AppError> {
    let url = Url::parse(base).map_err(|_| errors::invalid())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || base.len() > 2048
        || base.chars().any(char::is_control)
    {
        return Err(errors::invalid());
    }
    Ok(url)
}

// Resolve once and pin the result. Plain HTTP is only for local model servers,
// including Docker service names. Never follow a redirect or use a system proxy.
async fn client(url: &Url) -> Result<reqwest::Client, AppError> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(28));
    let host = url.host_str().ok_or_else(errors::invalid)?;
    let port = url.port_or_known_default().ok_or_else(errors::invalid)?;
    let address = match url.host().ok_or_else(errors::invalid)? {
        url::Host::Ipv4(ip) => (IpAddr::V4(ip), port).into(),
        url::Host::Ipv6(ip) => (IpAddr::V6(ip), port).into(),
        url::Host::Domain(_) => {
            let address = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((host, port)),
            )
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?
            .next()
            .ok_or_else(unavailable)?;
            builder = builder.resolve(host, address);
            address
        }
    };
    let ip = address.ip().to_canonical();
    if ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v) if v.is_link_local() || v.is_broadcast())
        || matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local())
        || (url.scheme() == "http" && !local(ip))
    {
        return Err(errors::invalid());
    }
    builder.build().map_err(|_| unavailable())
}

impl Provider for ChatCompletions<'_> {
    async fn complete(&self, instructions: &str, input: Value) -> Result<String, AppError> {
        let mut url = endpoint(&self.settings.base_url)?;
        url.path_segments_mut()
            .map_err(|_| errors::invalid())?
            .pop_if_empty()
            .extend(["chat", "completions"]);
        let mut request = client(&url).await?.post(url).json(&json!({
            "model": self.settings.model,
            "messages": [
                {"role":"system","content":instructions},
                {"role":"user","content":input.to_string()}
            ], "stream":false
        }));
        if let Some(key) = &self.key {
            request = request.bearer_auth(key.as_str());
        }
        let response = request.send().await.map_err(|_| unavailable())?;
        if !response.status().is_success() {
            return Err(unavailable());
        }
        let bytes = open_compliance_core::connector_response_limit::read_response_body(
            response,
            None,
            Some(256 * 1024),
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
        || text.chars().count() > 16000
        || key.is_some_and(|k| text.contains(k.as_str()))
    {
        return Err(unavailable());
    }
    Ok(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_embedded_credentials_and_provider_echo() {
        for base in [
            "file:///tmp",
            "https://user@host/v1",
            "https://host/?token=x",
            "http://host/#key",
        ] {
            assert!(endpoint(base).is_err());
        }
        let key = WipedString::new("synthetic".into());
        let response = br#"{"choices":[{"message":{"content":"Bearer synthetic"}}]}"#;
        assert!(extract(response, Some(&key)).is_err());
        assert!(extract(br#"{"error":"internal details"}"#, None).is_err());
    }

    #[tokio::test]
    async fn rejects_remote_cleartext_and_link_local_without_connecting() {
        for base in [
            "http://192.0.2.1",
            "https://169.254.169.254",
            "http://[::ffff:192.0.2.1]",
        ] {
            assert!(client(&endpoint(base).unwrap()).await.is_err());
        }
    }
}
