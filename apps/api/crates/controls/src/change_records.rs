//! Non-code change management register (IAN-122): tracks changes made outside a code host
//! (cloud consoles, IAM, IdP/SSO, DNS/TLS, SaaS security settings, manual production database
//! operations, and endpoint MDM/EDR policies) with independent approval, emergency post-hoc
//! approval tracking, implementation records with linked evidence documents, period filtering,
//! previewed idempotent CSV imports, and an automation API route.

pub mod automation;
pub mod csv_import;
mod filter;
pub mod model;
pub mod routes;
mod store;
mod tell;

pub use filter::{IMPLEMENTATION_DUE_SQL, unrecorded_sql};
pub use store::{ChangeForHandoff, change_open_to, for_handoff};

pub use model::{
    CHECKLIST_LEN, ChangeCategory, ChangeEvidenceDocument, ChangeHistoryAction, ChangeHistoryEvent,
    ChangeOutcome, ChangeRecord, ChangeSettings, ChangeSource, ChangeState, ChangeSystemChoice,
    ChangeSystemKind, ChangeType, ChangeWork, EMERGENCY_WINDOW_MIN_HOURS, EmergencyApprovalStatus,
};

/// Largest JSON body a change record create/edit/transition write accepts.
pub const BODY_LIMIT: usize = crate::limits::BODY_LIMIT_64K;
