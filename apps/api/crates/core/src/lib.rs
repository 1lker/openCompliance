//! The shared base of the API: state and errors, validation, access and the route guard mechanism,
//! API tokens, people, paging, sign-in, the evidence store, settings and limits. It uses no
//! feature crate.

pub mod access;
pub mod account_mail;
pub mod api_core;
pub mod api_tokens;
pub mod attachment;
pub mod canonical_json;
pub mod capabilities;
pub mod config;
pub mod connection_wait;
pub mod connector_response_limit;
pub mod csv_export;
pub mod document_access;
pub mod due_soon;
pub mod email_page;
pub mod error_codes;
pub mod errors;
pub mod evidence_store;
pub mod file_pieces;
pub mod file_turns;
pub mod http_defaults;
pub mod installation_identity;
pub mod invalid_field;
pub mod limits;
pub mod malware_scan;
pub mod net_guard;
pub mod notices;
pub mod notification_events;
pub mod oidc_provider;
pub mod oidc_store;
pub mod outbound_mail;
pub mod outcome;
pub mod page_cursor;
pub mod people;
pub mod platform;
pub mod read_only_cache;
pub mod register_csv_export;
pub mod release;
pub mod request_id;
pub mod route_guard;
#[cfg(any(test, feature = "test-support"))]
pub mod scratch_database;
pub mod secret_wipe;
mod security_headers;
pub use security_headers::FrameOrigins;
pub mod server_page;
pub mod server_secret;
pub mod signin_throttle;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod trust_center_site;
mod unread_body;
pub mod validation;
pub mod visitor_places;
pub mod workspace_logo;
pub mod workspace_periods;

pub use api_core::{ApiError, AppError, AppState, ErrorCode, valid_id};

/// Reqwest's no-provider mode needs a process default before the first client.
pub fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .expect("install the TLS provider before building any clients");
    });
    rustls::crypto::CryptoProvider::get_default()
        .expect("TLS provider installed")
        .clone()
}

// The Rust test harness bypasses the CLI entry point, including in connector crates.
#[cfg(any(test, feature = "test-support"))]
ctor_lite::ctor! {
    // SAFETY: only initializes process-local state, without I/O or other constructors.
    unsafe fn install_test_tls_provider() {
        tls_provider();
    }
}
