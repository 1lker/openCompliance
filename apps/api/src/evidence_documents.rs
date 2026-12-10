//! `open_compliance_controls::evidence_documents`, with the document tests that hand the router
//! upload limits of their own.

pub(crate) use open_compliance_controls::evidence_documents::*;
#[cfg(test)]
use {
    self::settings::DocumentLimits, crate::AppState, crate::access, crate::access::Role,
    crate::evidence_store, crate::evidence_store::EvidenceStore, crate::people::PersonRef,
    axum::Extension, axum::body::Bytes, axum::http::StatusCode, axum::response::Response,
    chrono::Utc,
};
#[cfg(test)]
mod tests;
