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
mod tests {}
