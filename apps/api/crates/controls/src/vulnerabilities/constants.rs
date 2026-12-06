//! Documented constants and limits for the vulnerability register (IAN-121).
//!
//! Default remediation deadlines by severity match `remediation_tasks/constants.rs`:
//! Source: FedRAMP, "Plan of Action and Milestones"
//! (https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/):
//! Critical and High risks within 30 days of discovery, Moderate within 90 days, Low within 180
//! days. The product calls FedRAMP's "Moderate" "Medium", after the CVSS qualitative scale.
//!
//! Default severity scale: FIRST CVSS v3.1 Specification
//! (https://www.first.org/cvss/v3.1/specification-document).

use super::types::SeverityScale;

/// Critical: FedRAMP POA&M, "Critical and High risks ... within 30 days of discovery".
pub const DEFAULT_CRITICAL_DAYS: i32 = 30;
/// High: FedRAMP POA&M, "Critical and High risks ... within 30 days of discovery".
pub const DEFAULT_HIGH_DAYS: i32 = 30;
/// Medium: FedRAMP POA&M, "Moderate risks within 90 days of discovery".
pub const DEFAULT_MEDIUM_DAYS: i32 = 90;
/// Low: FedRAMP POA&M, "Low risks within 180 days of discovery".
pub const DEFAULT_LOW_DAYS: i32 = 180;

/// Default severity scale: FIRST CVSS v3.1 Specification.
pub const DEFAULT_SEVERITY_SCALE: SeverityScale = SeverityScale::CvssV3;

/// Human-readable source citation exposed by `GET /api/vulnerabilities/policy`.
pub const DEFAULT_SOURCE_CITATION: &str = "FedRAMP Plan of Action and Milestones (Critical 30d, High 30d, Moderate/Medium 90d, Low 180d; https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/); FIRST CVSS v3.1 Specification";

/// Minimum and maximum configurable fix-by days per severity.
pub const MIN_DEADLINE_DAYS: i32 = 1;
pub const MAX_DEADLINE_DAYS: i32 = 3650;

/// Largest JSON body accepted by non-import vulnerability write routes.
pub const BODY_LIMIT: usize = 32 * 1024;
/// Largest JSON body accepted by CSV import preview and apply routes.
pub const IMPORT_BODY_LIMIT: usize = 2 * 1024 * 1024;
/// Maximum raw CSV payload size in bytes accepted for import.
pub const MAX_CSV_BYTES: usize = 1024 * 1024;
/// Maximum number of data rows accepted in one CSV import.
pub const MAX_CSV_ROWS: usize = 500;

/// Maximum lengths of text fields, in Unicode scalar values.
pub const TITLE_MAX: usize = 160;
pub const DESCRIPTION_MAX: usize = 4000;
pub const REASON_MAX: usize = 2000;
pub const EVIDENCE_NOTE_MAX: usize = 2000;
pub const EVIDENCE_REFERENCE_MAX: usize = 500;
pub const CVSS_VECTOR_MAX: usize = 160;
pub const SCANNER_NAME_MAX: usize = 120;
pub const EXTERNAL_KEY_MAX: usize = 160;
pub const REFERENCE_MAX: usize = 255;
pub const MAX_REFERENCES: usize = 20;
pub const SEARCH_MAX: usize = 160;
pub const HISTORY_LIMIT: i64 = 100;
