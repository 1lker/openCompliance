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
        IpAddr::V6(v) => {
            v.is_loopback()
                || (v.is_unique_local() && v.segments() != [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254])
        }
    }
}

// Local mode is a separate destination class. A change in DNS must never
// switch a configured destination between the two classes.
fn allowed(ip: IpAddr, allow_local: bool) -> bool {
    let ip = ip.to_canonical();
    if allow_local {
        return local(ip);
    }
    match ip {
        IpAddr::V4(v) => {
            !local(ip)
                && !v.is_link_local()
                && !v.is_documentation()
                && !matches!(
                    v.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                        | [168, 63, 129, 16]
                )
        }
        IpAddr::V6(v) => {
            matches!(v.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, ..]
                )
        }
    }
}

pub(super) fn endpoint(base: &str, allow_local: bool) -> Result<Url, AppError> {
    let url = Url::parse(base).map_err(|_| errors::invalid())?;
    if !matches!(url.scheme(), "http" | "https")
        || (url.scheme() == "http" && !allow_local)
        || match url.host() {
            Some(url::Host::Ipv4(ip)) => !allowed(ip.into(), allow_local),
            Some(url::Host::Ipv6(ip)) => !allowed(ip.into(), allow_local),
            Some(url::Host::Domain(_)) => false,
            None => true,
        }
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
async fn client(url: &Url, allow_local: bool) -> Result<reqwest::Client, AppError> {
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
    if !allowed(address.ip(), allow_local) {
        return Err(errors::invalid());
    }
    builder.build().map_err(|_| unavailable())
}

impl Provider for ChatCompletions<'_> {
    async fn complete(&self, instructions: &str, input: Value) -> Result<String, AppError> {
        let mut url = endpoint(&self.settings.base_url, self.settings.allow_local)?;
        url.path_segments_mut()
            .map_err(|_| errors::invalid())?
            .pop_if_empty()
            .extend(["chat", "completions"]);
        let mut request = client(&url, self.settings.allow_local)
            .await?
            .post(url)
            .json(&json!({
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
        use open_compliance_core::connector_response_limit::{
            deployment_limit, read_response_body_with_limit,
        };
        let limit = 256 * 1024;
        let bytes = read_response_body_with_limit(
            response,
            None,
            Some(deployment_limit().unwrap_or(limit).min(limit)),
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

    #[tokio::test]
    async fn refuses_oversized_replies_even_when_the_completion_is_short() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let settings = Settings {
            base_url: format!("http://{}", listener.local_addr().unwrap()),
            allow_local: true,
            ..Default::default()
        };
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).unwrap() > 0);
            let reply =
                json!({"choices":[{"message":{"content":"OK"}}],"padding":"x".repeat(256*1024)})
                    .to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{reply}"
            );
        });
        let provider = ChatCompletions {
            settings: &settings,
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
    fn requires_explicit_local_mode_for_literals_and_resolved_addresses() {
        for host in [
            "127.0.0.1",
            "10.0.0.1",
            "[::1]",
            "[::ffff:192.168.1.1]",
            "[fd00::2]",
        ] {
            let base = format!("https://{host}");
            assert!(endpoint(&base, false).is_err());
            assert!(endpoint(&base, true).is_ok());
        }
        for host in [
            "169.254.169.254",
            "0.0.0.0",
            "100.100.100.200",
            "[fe80::1]",
            "[fd00:ec2::254]",
            "[64:ff9b::1]",
        ] {
            for mode in [false, true] {
                assert!(endpoint(&format!("https://{host}"), mode).is_err());
            }
        }
        assert!(endpoint("http://example.test", false).is_err());
        assert!(endpoint("https://example.test", false).is_ok());
        assert!(!allowed("8.8.8.8".parse().unwrap(), true));
    }
}
