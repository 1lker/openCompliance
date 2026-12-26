mod approval_example;
mod azure_entra_groups;
mod cli;
mod crates;
#[cfg(test)]
#[path = "test_support/ddl_isolation_tests.rs"]
mod ddl_isolation_tests;
mod deployment;
mod deployment_check;
#[cfg(test)]
mod error_contract_tests;
mod installation_cli;
mod logging;
#[cfg(test)]
#[path = "test_support/mdm_races.rs"]
mod mdm_races;
mod openapi;
mod ops_health;
mod ops_metrics;
#[cfg(test)]
mod recovery_tests;
mod route_guard_app;
mod router;
mod runtime_config;
mod setup_check;
#[cfg(test)]
mod single_hr_parity_tests;
#[cfg(test)]
mod test_support;
mod trust_site_cli;

mod access_reviews;
mod ai_assistant;
mod ai_drafting;
mod anthropic;
mod api_tokens;
mod assignment_members;
mod auth0;
mod aws_connector;
mod azure;
mod azure_devops;
mod bamboohr;
mod bitbucket;
mod change_records;
mod check_drafts;
mod check_review;
mod checks;
mod clerk;
mod cloudflare;
mod confluence;
mod connector_contract;
mod connector_coverage;
mod connector_inventory;
mod crowdstrike_falcon;
mod custom_rules;
mod datadog;
mod deel;
mod digitalocean_connector;
mod doppler;
mod email_domain;
mod entra;
mod evidence_documents;
mod evidence_upload;
mod external_findings;
mod fleet;
mod gdpr_profile;
mod github_remediation;
mod github_repositories;
mod github_routes;
mod github_schedule;
mod github_tests;
mod gitlab;
mod google_cloud;
mod google_routes;
mod handoff_package;
mod hetzner;
mod intune;
mod jamf_pro;
mod jira;
mod jumpcloud_connector;
mod kandji;
mod knowbe4;
mod kubernetes;
mod linear;
mod member_handover;
pub mod members;
mod microsoft_defender_endpoint;
mod mongodb_atlas_connector;
mod my_work;
mod netlify;
mod terraform;
use open_compliance_controls::new_hires;
mod hibob;
mod notifications;
mod notion;
mod oci;
mod oidc_store;
mod okta_connector;
mod onepassword;
mod openai;
mod page_cursor;
mod pagerduty_connector;
mod people;
mod people_joins;
mod personio;
mod posthog;
mod prowler_imports;
mod qualys_vmdr;
mod remediation_tasks;
mod render_connector;
mod rippling;
mod security_questionnaires;
mod sentinelone;
mod sentry;
mod setup_checklist;
mod signin_throttle;
mod slack_connector;
mod snowflake;
mod snyk;
mod sophos_central;
mod supabase;
mod tailscale;
mod task_sync;
mod tenable_vm;
mod test_catalog;
mod test_tickets;
mod vercel;
mod websites;
mod workspace_activity;
mod workspace_brand;
mod workspace_name;
mod zendesk;

// The tests of these features are built by `program_tests.rs`. If the compiler says one of these names
// is "defined multiple times", or a test cannot find `crate::<feature>::tests`, move that test's `mod`
// line from here to `program_tests.rs`.
use open_compliance_audit::{
    audit_engagement, data_subject_requests, evidence_retention, governance, incidents,
    platform_migration, processing_activities, trust_center, vendors,
};
use open_compliance_controls::{
    devices, framework_packs, hipaa_sra, offboarding, training, vulnerabilities,
};
use open_compliance_views::gdpr_readiness;
mod control_register {
    pub(crate) use open_compliance_controls::control_register::*;
    #[cfg(test)]
    pub(crate) mod tests {
        pub(crate) use crate::test_support::requests::*;
    }
}

pub(crate) use crates::*;

pub use cli::run;
#[doc(hidden)]
pub use openapi::{Api, contract, v1};
pub use route_guard_app::{app, trust_center_site};
#[doc(hidden)]
pub use router::api_routes;
pub(crate) use runtime_config::{
    DEFAULT_BIND, configured_evidence_store, database_options, database_pool,
    runtime_access_configuration,
};
