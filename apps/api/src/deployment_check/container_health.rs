use std::{
    env,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use reqwest::{StatusCode, redirect::Policy};
use serde::Deserialize;

use crate::{DEFAULT_BIND, oidc_provider::REQUEST_TIMEOUT};

const HEALTH_PATH: &str = "/api/health/ready";

#[derive(Deserialize)]
struct Health {
    status: String,
}

/// The URL that reaches the API's health endpoint for a value the server accepts as `APP_BIND`.
/// An unspecified address listens on every interface, so the check uses loopback of the same
/// family; any other address or host name is reached as bound.
fn health_url(bind: &str) -> Option<String> {
    if let Ok(address) = bind.parse::<SocketAddr>() {
        let address = match address.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
            }
            IpAddr::V6(ip) if ip.is_unspecified() => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), address.port())
            }
            _ => address,
        };
        return Some(format!("http://{address}{HEALTH_PATH}"));
    }
    let (host, port) = bind.rsplit_once(':')?;
    let valid_host = !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.');
    (valid_host && port.parse::<u16>().is_ok()).then(|| format!("http://{bind}{HEALTH_PATH}"))
}

/// Asks the API running in this container whether it, its database, its migrations and its
/// evidence directory are ready, through the `/api/health/ready` readiness endpoint.
pub(crate) async fn healthy() -> bool {
    let bind = env::var("APP_BIND").unwrap_or_else(|_| DEFAULT_BIND.into());
    let Some(url) = health_url(&bind) else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .build()
    else {
        return false;
    };
    let Ok(response) = client.get(url).send().await else {
        return false;
    };
    response.status() == StatusCode::OK
        && response
            .json::<Health>()
            .await
            .is_ok_and(|health| health.status == "ok")
}

#[cfg(test)]
mod tests {
    use super::health_url;

    #[test]
    fn the_health_url_reaches_every_bind_address_the_server_accepts() {
        for (bind, url) in [
            (
                "0.0.0.0:3000",
                Some("http://127.0.0.1:3000/api/health/ready"),
            ),
            ("[::]:3000", Some("http://[::1]:3000/api/health/ready")),
            (
                "127.0.0.1:8080",
                Some("http://127.0.0.1:8080/api/health/ready"),
            ),
            (
                "10.1.2.3:3000",
                Some("http://10.1.2.3:3000/api/health/ready"),
            ),
            ("[::1]:3000", Some("http://[::1]:3000/api/health/ready")),
            (
                "localhost:3000",
                Some("http://localhost:3000/api/health/ready"),
            ),
            (
                "api.internal:3000",
                Some("http://api.internal:3000/api/health/ready"),
            ),
            ("localhost", None),
            (":3000", None),
            ("localhost:port", None),
            ("user@host:3000", None),
        ] {
            assert_eq!(health_url(bind).as_deref(), url, "{bind}");
        }
    }

    /// The image's dependency stage copies, stubs and cleans every workspace crate, so the image
    /// build loads the whole workspace.
    #[test]
    fn the_image_build_names_every_workspace_crate() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let dockerfile = std::fs::read_to_string(root.join("../../Dockerfile")).unwrap();
        let stubbed: Vec<&str> = dockerfile
            .lines()
            .find(|line| line.contains("for member in"))
            .unwrap()
            .split(|c: char| c.is_whitespace() || c == ';')
            .collect();
        for entry in root.join("crates").read_dir().unwrap() {
            let crate_root = entry.unwrap().path();
            let name = crate_root
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let manifest = std::fs::read_to_string(crate_root.join("Cargo.toml")).unwrap();
            let package = manifest
                .lines()
                .find_map(|line| line.strip_prefix("name = \""))
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap();
            assert!(
                dockerfile.contains(&format!(
                    "COPY apps/api/crates/{name}/Cargo.toml apps/api/crates/{name}/\n"
                )),
                "copy crates/{name}/Cargo.toml"
            );
            assert!(stubbed.contains(&name.as_str()), "stub crates/{name}");
            assert!(
                dockerfile.contains(&format!("-p {package} ")),
                "clean {package}"
            );
        }
    }
}
