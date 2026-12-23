use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

mod automatic;
mod close;
mod dsr;
mod fix;
mod models;
mod nonconformity;
mod open;
mod queries;
mod sql;
mod types;

pub use crate::checks::{TASK_OPEN, follows_check};

pub use automatic::{AUTOMATIC_SEVERITY, open_for_failed_check};
pub use dsr::{
    ReassignDsrTaskResult, open_dsr_system_task, reassign_dsr_system_task, sync_dsr_task_due_dates,
};
pub use models::{FindingRemediation, RemediationClosureWithoutProof, RemediationTask};
pub use nonconformity::{
    NonconformityTaskInput, close_nonconformity_task, open_nonconformity, update_nonconformity_task,
};
pub use queries::closures_without_proof;
pub use sql::{
    ONE_TASK_PER_CONTROL_REVIEW, ONE_TASK_PER_NONCONFORMITY, ONE_TASK_PER_VENDOR_FINDING,
    SUBJECT_LOCK, another_verifier, finding_remediation_json, fixed_on_time, nonconformity_title,
    reviewed_control_title,
};
pub use types::{
    DueDateDefaults, FindingRemediationStatus, REMEDIATION_OWNERS, RemediationListStatus, Severity,
    SourceKind,
};

pub(crate) use close::close;
pub(crate) use fix::{fix, fix_document_owner, send_back, verify};
pub(crate) use open::open;
pub(crate) use open::tell_owner;
pub(crate) use queries::{due_date_defaults, list, read};
pub(crate) use types::{Error, Filter, Opening};

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HistoryKind {
    Assigned,
    /// The assignee recorded the fix with its document.
    Fixed,
    /// Program management sent the recorded fix back with a reason.
    Returned,
    Verified,
    /// Program management closed a disconnected connector's task without proof and with a reason.
    ClosedWithoutProof,
}
