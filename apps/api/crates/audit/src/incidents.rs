//! Security incidents and personal data breaches register (IAN-98):
//! - Incident records with editable severity tiers, exercise isolation, affected Program scope
//!   systems, and linked controls, risks, and evidence documents.
//! - Append-only immutable chronological timeline (DB trigger + no edit/delete routes).
//! - Personal data breach assessment with server-computed GDPR Art. 33(1) 72-hour UTC notification
//!   deadline, Art. 33/34 decisions & checklists, late delay-reason enforcement, and closing review.
//! - Reports to authorities under NIS2 and DORA, with the deadline of each (`reporting`).
//! - Exercise records with recovery targets, measured results, approval and a schedule per type
//!   (`exercise`).
//! - Owned follow-up items created on incident close and audit engagement selection with restricted
//!   breach fields redacted by default for external reviewers.

pub mod bulk;
pub mod clock;
pub mod constants;
pub mod exercise;
pub mod export;
pub mod reporting;
pub mod routes;
pub mod store;
pub mod types;
pub mod validation;

pub use constants::BODY_LIMIT;
pub use types::ExerciseFilter;
