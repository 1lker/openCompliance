use std::{env, net::SocketAddr};

use reqwest::{StatusCode, redirect::Policy};
use serde::Deserialize;

use crate::{DEFAULT_BIND, oidc_provider::REQUEST_TIMEOUT};

const HEALTH_PATH: &str = "/api/health";

#[derive(Deserialize)]
struct Health {
    status: String,
}

/// Asks the API running in this container whether it and its database are ready, through the
/// same `/api/health` endpoint the reverse proxy can use.
pub(crate) async fn healthy() -> bool {
    let bind = env::var("APP_BIND").unwrap_or_else(|_| DEFAULT_BIND.into());
    let Some(port) = bind
        .parse::<SocketAddr>()
        .ok()
        .map(|address| address.port())
    else {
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
    let Ok(response) = client
        .get(format!("http://127.0.0.1:{port}{HEALTH_PATH}"))
        .send()
        .await
    else {
        return false;
    };
    response.status() == StatusCode::OK
        && response
            .json::<Health>()
            .await
            .is_ok_and(|health| health.status == "ok")
}
