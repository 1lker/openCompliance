//! Controls and what supports them: the control register with policies, risks, scope and the
//! starter library, framework packs, check review and exceptions, check drafts, evidence documents,
//! external findings and the test catalogue. It uses `core`, `identity`, `connectors`, the GitHub client and
//! every connector crate whose rules the catalogue lists.

pub mod ai_drafting;
pub mod change_records;
pub mod check_basis;
pub mod check_drafts;
pub mod check_review;
pub mod check_review_store;
pub mod code_checks;
pub mod connector_record;
pub mod control_register;
pub mod custom_lists;
pub mod custom_rules;
pub mod custom_tests;
pub mod devices;
pub mod document_files;
pub mod evidence_documents;
pub mod evidence_forms;
pub mod evidence_prechecks;
pub mod evidence_upload;
pub mod external_findings;
pub mod framework_packs;
pub mod governance_registers;
pub mod hipaa_sra;
pub mod independence;
pub mod isms_registers;
pub mod left_out_resources;
pub mod new_hires;
pub mod offboarding;
pub mod pdf_guard;
pub mod pdf_load;
pub mod pdf_process;
pub mod people_register;
pub mod people_source;
mod program_activity;
pub mod prowler_imports;
pub mod register_import;
pub mod restore_drills;
mod routes;
pub mod security_questionnaires;
pub mod test_applicability;
pub mod test_catalog;
pub mod training;
pub mod vulnerabilities;

use open_compliance_anthropic::anthropic;
use open_compliance_auth0::auth0;
use open_compliance_aws::aws_connector;
use open_compliance_azure::azure;
use open_compliance_azure_devops::azure_devops;
use open_compliance_bitbucket::bitbucket;
use open_compliance_clerk::clerk;
use open_compliance_cloudflare::cloudflare;
use open_compliance_confluence::confluence;
use open_compliance_connectors::{
    checks, connector_contract, device_roster, hr_roster, people_list, roster_age, test_settings,
    training_roster,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, capabilities, config, errors, evidence_store,
    file_turns, http_defaults, installation_identity, limits, malware_scan, notices,
    notification_events, oidc_provider, page_cursor, people, route_guard, valid_id, validation,
};
use open_compliance_crowdstrike_falcon::crowdstrike_falcon;
use open_compliance_datadog::datadog;
use open_compliance_digitalocean::digitalocean_connector;
use open_compliance_doppler::doppler;
use open_compliance_email_domain::email_domain;
use open_compliance_entra::entra;
use open_compliance_fleet::fleet;
use open_compliance_github::{github_remediation_store, github_store, github_tests};
use open_compliance_github_client::github_approval;
use open_compliance_gitlab::gitlab;
use open_compliance_google::google_routes;
use open_compliance_google_cloud::google_cloud;
use open_compliance_hetzner::hetzner;
use open_compliance_hibob::hibob;
use open_compliance_hr::{bamboohr, deel, rippling};
use open_compliance_intune::intune;
use open_compliance_jamf_pro::jamf_pro;
use open_compliance_jira::jira;
use open_compliance_jumpcloud::jumpcloud_connector;
use open_compliance_kandji::kandji;
use open_compliance_knowbe4::knowbe4;
use open_compliance_kubernetes::kubernetes;
use open_compliance_linear::linear;
use open_compliance_microsoft_defender_endpoint::microsoft_defender_endpoint;
use open_compliance_mongodb_atlas::mongodb_atlas_connector;
use open_compliance_netlify::netlify;
use open_compliance_notion::notion;
use open_compliance_oci::oci;
use open_compliance_okta::okta_connector;
use open_compliance_onepassword::onepassword;
use open_compliance_openai::openai;
use open_compliance_pagerduty::pagerduty_connector;
use open_compliance_personio::personio;
use open_compliance_posthog::posthog;
use open_compliance_qualys_vmdr::qualys_vmdr;
use open_compliance_render::render_connector;
use open_compliance_sentinelone::sentinelone;
use open_compliance_sentry::sentry;
use open_compliance_slack::slack_connector;
use open_compliance_snowflake::snowflake;
use open_compliance_snyk::snyk;
use open_compliance_sophos_central::sophos_central;
use open_compliance_supabase::supabase;
use open_compliance_tailscale::tailscale;
use open_compliance_tenable_vm::tenable_vm;
use open_compliance_terraform::terraform;
use open_compliance_vercel::vercel;
use open_compliance_websites::websites;
use open_compliance_zendesk::zendesk;

pub use routes::routes;

#[cfg(test)]
mod identity_evidence_tests;
