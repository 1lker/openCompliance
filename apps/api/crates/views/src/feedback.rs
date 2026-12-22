//! Where the app's `Send feedback` leads, for the member who asks.
//!
//! The server sends nothing anywhere: the web app opens a page the member reads, completes and
//! sends themselves. By default that is this project's public GitHub repository, which only
//! internal members are offered. An outside auditor, a tester or a participant is a guest in the
//! workspace: they may not know that the software is a public project of its own, and what they
//! write there could publish their client's or employer's data. An operator who names their own
//! address (`OPEN_COMPLIANCE_FEEDBACK=https://…` or `mailto:…`) offers it to every member, since
//! it stays with the people who run the installation. `OPEN_COMPLIANCE_FEEDBACK=off` removes it.

use std::io;

use axum::{Json, extract::State, http::HeaderMap};
use open_compliance_core::config;
use reqwest::Url;
use serde::Serialize;
use utoipa::ToSchema;

use crate::{ApiError, AppError, AppState, access};

/// `off`, an `https:` or `mailto:` address, or unset for this project's GitHub repository.
pub const SETTING: &str = "OPEN_COMPLIANCE_FEEDBACK";

/// Where feedback goes, for the member who asks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(tag = "destination", rename_all = "snake_case")]
pub enum Feedback {
    /// This project's public GitHub repository.
    Github,
    /// The address the operator of this server named.
    Address { address: String },
    /// Not offered to this member, or turned off on this server.
    Off,
}

/// The destination [`SETTING`] names. Any other value is refused at start, so a mistyped "off"
/// never leaves the public repository on offer.
pub fn configured(value: Option<&str>) -> io::Result<Feedback> {
    let value = value.unwrap_or_default().trim();
    match value.to_ascii_lowercase().as_str() {
        "" | "github" | "on" | "true" | "1" => return Ok(Feedback::Github),
        "off" | "false" | "0" => return Ok(Feedback::Off),
        _ => {}
    }
    Url::parse(value)
        .ok()
        .filter(|url| match url.scheme() {
            "https" => url.username().is_empty() && url.password().is_none(),
            "mailto" => url.path().contains('@'),
            _ => false,
        })
        .map(|url| Feedback::Address {
            address: url.into(),
        })
        .ok_or_else(|| {
            config::invalid_setting(
                SETTING,
                "must be off, github, or an https: or mailto: address",
            )
        })
}

#[utoipa::path(
    get, path = "/api/feedback", operation_id = "getFeedbackDestination",
    responses(
        (status = 200, description = "Where Send feedback leads for this member: this project's public GitHub repository (internal members only), the address this server's operator named, or nowhere", body = Feedback),
        (status = 401, description = "A session is required", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Feedback>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let destination = configured(config::environment(SETTING).as_deref()).unwrap_or(Feedback::Off);
    Ok(Json(match destination {
        Feedback::Github if !member.is_operator() => Feedback::Off,
        destination => destination,
    }))
}
