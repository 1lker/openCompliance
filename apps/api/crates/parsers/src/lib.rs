//! File readers shared by imports and the standalone parser harness.
use open_compliance_core::{
    AppError, ErrorCode, config, errors, evidence_store, limits, validation,
};

pub mod change_records;
pub mod evidence_documents;
pub mod evidence_retention {
    pub mod redactions {
        pub mod csv;
        pub mod text_matcher;
        pub use csv::redact_csv_terms_bounded;
        pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";
    }
}
pub mod platform_migration {
    pub mod archive;
    pub mod constants;
    pub mod drata_snapshot;
    pub mod html;
}
pub mod prowler_imports {
    pub mod catalog;
    pub mod parser;
    pub mod versions;
}
pub mod framework_packs {
    pub mod catalogue;
    pub mod format;
}
pub mod control_register {
    pub mod policies;
    pub mod starter_controls {
        pub mod library;
    }
}
