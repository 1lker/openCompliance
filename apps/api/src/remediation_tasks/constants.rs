//! Default remediation timelines by severity, in calendar days after discovery. Source: FedRAMP,
//! "Plan of Action and Milestones" (https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/):
//! Critical and High risks within 30 days of discovery, Moderate within 90 days, Low within 180
//! days. The product calls FedRAMP's "Moderate" "Medium", after the CVSS qualitative scale.

/// Critical: FedRAMP POA&M, "Critical and High risks ... within 30 days of discovery".
pub(crate) const REMEDIATION_DUE_DAYS_CRITICAL: u64 = 30;
/// High: FedRAMP POA&M, "Critical and High risks ... within 30 days of discovery".
pub(crate) const REMEDIATION_DUE_DAYS_HIGH: u64 = 30;
/// Medium: FedRAMP POA&M, "Moderate risks within 90 days of discovery".
pub(crate) const REMEDIATION_DUE_DAYS_MEDIUM: u64 = 90;
/// Low: FedRAMP POA&M, "Low risks within 180 days of discovery".
pub(crate) const REMEDIATION_DUE_DAYS_LOW: u64 = 180;
