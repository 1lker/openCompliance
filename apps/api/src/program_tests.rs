//! The second half of the router package's library tests: the program, the people and the audit. A
//! test program of its own, so that both halves compile at the same time.
#![allow(unused_imports)] // each module re-exports its crate's module whole, for the tests' `use super::*`

#[path = "test_support/clock_skew.rs"]
mod clock_skew;
mod crates;
#[allow(dead_code)] // the first half uses the rest
mod test_support;

mod asset_routes;
mod audit_engagement;
mod control_register;
mod cookie_banner_tests;
mod data_subject_requests;
mod devices;
mod evidence_retention;
mod framework_packs;
mod gdpr_readiness;
mod governance;
mod handoff_package;
mod hipaa_sra;
mod incidents;
mod offboarding;
mod platform_migration;
mod processing_activities;
mod training;
mod trust_center;
mod vendors;
mod vulnerabilities;

pub(crate) use crates::*;
pub(crate) use open_compliance_api::{Api, api_routes, app, contract};

mod openapi {
    pub(crate) use open_compliance_api::v1;
}
mod route_guard_app {
    pub(crate) use {crate::test_support::serving, open_compliance_api::trust_center_site};
}
pub(crate) use open_compliance_azure::azure;
pub(crate) use open_compliance_connectors::connector_contract;
pub(crate) use open_compliance_controls::evidence_documents;
pub(crate) use open_compliance_core::{oidc_store, people};
pub(crate) use open_compliance_github::{github_repositories, github_routes};
pub(crate) use open_compliance_identity::{api_tokens, members};
pub(crate) use open_compliance_remediation::remediation_tasks;
pub(crate) use open_compliance_slack::slack_connector;
pub(crate) use open_compliance_views::{my_work, notifications};
