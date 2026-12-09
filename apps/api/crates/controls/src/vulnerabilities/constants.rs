//! Documented constants and limits for the vulnerability register (IAN-121).
//!
//! Default remediation deadlines by severity are shared through `open_compliance_core::limits`
//! (FedRAMP Plan of Action and Milestones: Critical and High 30 days, Moderate/Medium 90 days,
//! Low 180 days). Text, page, and body limits reuse the workspace constants from `control_register`.
//!
//! Default severity scale: FIRST CVSS v3.1 Specification
//! (https://www.first.org/cvss/v3.1/specification-document).

use super::types::SeverityScale;

/// Critical: FedRAMP POA&M, "Critical and High risks ... within 30 days of discovery".
pub const DEFAULT_CRITICAL_DAYS: i32 = crate::limits::REMEDIATION_DUE_DAYS_CRITICAL as i32;
/// High: FedRAMP POA&M, "Critical and High risks ... within 30 days of discovery".
pub const DEFAULT_HIGH_DAYS: i32 = crate::limits::REMEDIATION_DUE_DAYS_HIGH as i32;
/// Medium: FedRAMP POA&M, "Moderate risks within 90 days of discovery".
pub const DEFAULT_MEDIUM_DAYS: i32 = crate::limits::REMEDIATION_DUE_DAYS_MEDIUM as i32;
/// Low: FedRAMP POA&M, "Low risks within 180 days of discovery".
pub const DEFAULT_LOW_DAYS: i32 = crate::limits::REMEDIATION_DUE_DAYS_LOW as i32;

/// Default severity scale: FIRST CVSS v3.1 Specification.
pub(crate) const DEFAULT_SEVERITY_SCALE: SeverityScale = SeverityScale::CvssV3;

/// Human-readable source citation exposed by `GET /api/vulnerabilities/policy`.
pub(crate) const DEFAULT_SOURCE_CITATION: &str = "FedRAMP Plan of Action and Milestones (Critical 30d, High 30d, Moderate/Medium 90d, Low 180d; https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/); FIRST CVSS v3.1 Specification";

/// Minimum configurable fix-by days per severity.
pub(crate) const MIN_DEADLINE_DAYS: i32 = 1;

/// Largest JSON body accepted by non-import vulnerability write routes.
pub const BODY_LIMIT: usize = crate::control_register::BODY_LIMIT;
/// Records returned per list and history page.
pub const PAGE_SIZE: usize = crate::control_register::PAGE_SIZE;

/// Maximum lengths of text fields, in Unicode scalar values.
pub const TITLE_MAX: usize = crate::control_register::TITLE_MAX;
pub(crate) const DESCRIPTION_MAX: usize = crate::control_register::TEXT_MAX;
pub(crate) const REASON_MAX: usize = crate::control_register::TEXT_MAX;
pub(crate) const EVIDENCE_NOTE_MAX: usize = crate::control_register::TEXT_MAX;
pub(crate) const EVIDENCE_REFERENCE_MAX: usize =
    crate::control_register::manual_evidence::DOCUMENT_REFERENCE_MAX;
pub(crate) const CVSS_VECTOR_MAX: usize = crate::control_register::TEXT_MAX;
pub(crate) const SCANNER_NAME_MAX: usize = crate::control_register::program_scope::NAME_LIMIT;
pub(crate) const EXTERNAL_KEY_MAX: usize = crate::control_register::TITLE_MAX;
pub(crate) const REFERENCE_MAX: usize = crate::control_register::TEXT_MAX;
pub(crate) const MAX_REFERENCES: usize =
    crate::control_register::applicability_statements::MAX_CITATIONS_PER_ENTRY as usize;
pub(crate) const SEARCH_MAX: usize = crate::control_register::TITLE_MAX;
