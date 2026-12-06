//! Default remediation timelines by severity, in calendar days after discovery. Defined once in
//! `open_compliance_core::limits` (FedRAMP POA&M defaults) and re-exported here for remediation
//! tasks and their tests.

pub use crate::limits::{
    REMEDIATION_DUE_DAYS_CRITICAL, REMEDIATION_DUE_DAYS_HIGH, REMEDIATION_DUE_DAYS_LOW,
    REMEDIATION_DUE_DAYS_MEDIUM,
};
