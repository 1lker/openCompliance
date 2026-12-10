//! `open_compliance_google::google_routes`, with the Google Workspace tests that drive the router
//! with a connector configuration of their own or call handlers through the router's helper.

pub(crate) use open_compliance_google::google_routes::*;
#[cfg(test)]
use {
    crate::AppState, crate::access, axum::Extension, axum::Form, axum::Json, axum::extract::State,
    axum::http::HeaderMap, axum::http::StatusCode, axum::http::header,
};
#[cfg(test)]
mod tests;
