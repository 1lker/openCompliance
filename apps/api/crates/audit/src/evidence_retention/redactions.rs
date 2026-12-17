//! Immutable redacted derivatives for uploaded document versions and connector check receipts.
//!
//! Redacted derivatives never alter original stored bytes, check receipts, or their digests:
//! - Document redactions write a separate content-addressed object into `EvidenceStore` and record
//!   both `original_digest` and `redacted_digest` in `evidence_redactions`.
//! - Check receipt redactions deterministically mask named fields in a cloned canonical sorted-key
//!   JSON payload and compute `redacted_digest = "sha256:" || sha256(canonical_json_bytes)`.

mod checks;
mod document_file;
mod document_text;
mod masking;
mod store;
mod types;

#[cfg(test)]
mod tests;

use open_compliance_parsers::evidence_retention::redactions::{csv, text_matcher};

pub use checks::*;
pub use csv::redact_csv_terms_bounded;
pub use document_file::*;
pub use document_text::*;
pub use masking::redact_check_payload;
pub use store::redacted_attachment;
pub use text_matcher::{replace_case_insensitive_terms, replace_case_insensitive_terms_bounded};
pub use types::{
    CheckRedactionListResponse, CreateCheckRedactionRequest, CreateTextDocumentRedactionRequest,
    DocumentRedactionListResponse, HEADER_CONTENT_REDACTED, HEADER_ORIGINAL_DIGEST,
    HEADER_REDACTED_DIGEST, PROTECTED_CHECK_FIELDS, RedactionListQuery, RedactionRecord,
    RedactionResponse, RedactionSummary, RedactionTargetKind, UploadDocumentRedactionQuery,
};

pub(crate) use store::{resolve_check_redaction, resolve_document_redaction};
pub(crate) use types::ResolvedDocumentRedaction;
