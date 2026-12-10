//! `open_compliance_controls::external_findings`, with the finding tests that drive the router,
//! and its report file module.

pub(crate) use open_compliance_controls::external_findings::*;
#[cfg(test)]
use {crate::AppState, crate::access, crate::access::Role};
#[cfg(test)]
mod tests;
/// `open_compliance_controls::external_findings::report_files`, with the report file tests that
/// hand the router upload limits of their own and open the database the way the CLI does.
pub(crate) mod report_files {
    pub(crate) use open_compliance_controls::external_findings::report_files::*;
    #[cfg(test)]
    use {
        crate::AppState, crate::access, crate::evidence_documents::settings::DocumentLimits,
        axum::Extension, axum::http::HeaderMap, axum::http::StatusCode, axum::response::Response,
    };
    #[cfg(test)]
    mod tests;
}
