//! The audit: engagements with their team, period, samples and handoff, the signed handoff
//! package, and vendors. It uses `core`, `connectors`, the GitHub client, `github`, `controls`,
//! `identity` and `remediation`.

pub mod access_reviews;
pub mod audit_engagement;
pub mod cookies;
pub mod data_subject_requests;
pub mod evidence_archive;
pub mod evidence_retention;
pub mod gdpr_profile;
pub mod governance;
pub mod handoff_package;
pub mod incidents;
pub mod platform_migration;
pub mod processing_activities;
mod routes;
pub mod soc2_documents;
pub mod system_accounts;
pub mod trust_center;
pub mod vendors;
pub mod workspace_export_jobs;

use open_compliance_connectors::{checks, connector_contract, test_settings, test_title_search};
use open_compliance_controls::{
    check_basis, check_review, check_review_store, control_register, custom_rules, custom_tests,
    evidence_documents, external_findings, framework_packs, new_hires, offboarding,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, account_mail, attachment, canonical_json,
    capabilities, config, connection_wait, csv_export, email_page, errors, evidence_store,
    file_turns, limits, malware_scan, notices, notification_events, outbound_mail, page_cursor,
    people, route_guard, server_secret, valid_id, validation, workspace_logo, workspace_periods,
};
use open_compliance_github::{github_repositories, github_routes, github_store};
use open_compliance_github_client::{github_approval, github_source, github_transport};
use open_compliance_identity::{assignment_members, members, workspace_brand};
use open_compliance_remediation::remediation_tasks;

pub use routes::{routes, trust_center_site_routes, workspace_export_routes};

// Only the recovery schema check consumes the inventory until the format is reviewed.
#[cfg(any(test, feature = "test-support"))]
pub mod workspace_export;
