//! Views across features: my work, notifications, policy distribution reminders, workspace
//! activity, a person's own record, a member's owned work and its handover, connector coverage, the connector inventory
//! routes, needs attention, the setup checklist, the test catalogue routes and view, and the status
//! an API token reads. It uses `core`, `connectors`, `github`, `google`, `azure`, `google-cloud`,
//! `aws`, `identity` (a handover's membership change), `controls`, `remediation` and `audit`; only
//! the router uses it.

pub mod api_status;
pub mod asset_routes;
pub mod backup_watch;
pub mod check_routes;
pub mod connector_coverage;
pub mod connector_inventory_routes;
pub mod connector_settings_routes;
pub mod custom_rule_view;
pub mod feedback;
pub mod gdpr_readiness;
pub mod invitation_email;
pub mod isms_suggestions;
pub mod iso27001_isms;
pub mod member_handover;
pub mod my_work;
pub mod needs_attention;
pub mod notifications;
pub mod ops_metrics;
pub mod person_record;
pub mod policy_reminders;
pub mod record_comments;
pub mod release_update;
mod routes;
pub mod setup_checklist;
pub mod test_catalog_routes;
pub mod test_catalog_view;
mod test_exceptions;
pub mod test_owners;
pub mod test_selection_routes;
pub mod test_settings_routes;
pub mod test_tickets;
pub mod trends;
pub mod workspace_activity;
pub mod workspace_areas;
pub mod workspace_usage;

use open_compliance_anthropic::anthropic;
use open_compliance_audit::{access_reviews, audit_engagement, system_accounts, vendors};
use open_compliance_auth0::auth0;
use open_compliance_aws::aws_connector;
use open_compliance_azure::azure;
use open_compliance_azure_devops::azure_devops;
use open_compliance_bitbucket::bitbucket;
use open_compliance_clerk::clerk;
use open_compliance_cloudflare::cloudflare;
use open_compliance_confluence::confluence;
use open_compliance_connectors::{
    checks, connector_contract, connector_inventory, device_roster, test_settings,
    test_title_search, token_account,
};
use open_compliance_controls::{
    check_review, check_review_store, code_checks, control_register, devices, evidence_documents,
    external_findings, framework_packs, isms_registers, left_out_resources, people_register,
    test_applicability, test_catalog,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, api_tokens, canonical_json, capabilities,
    config, errors, evidence_store, limits, net_guard, notification_events, page_cursor, people,
    route_guard, secret_wipe, server_secret, valid_id, validation,
};
use open_compliance_crowdstrike_falcon::crowdstrike_falcon;
use open_compliance_datadog::datadog;
use open_compliance_digitalocean::digitalocean_connector;
use open_compliance_doppler::doppler;
use open_compliance_entra::entra;
use open_compliance_fleet::fleet;
use open_compliance_github::{
    github_inventory, github_repositories, github_routes, github_store, github_tests,
    portable_bundle,
};
use open_compliance_gitlab::gitlab;
use open_compliance_google::google_routes;
use open_compliance_google_cloud::google_cloud;
use open_compliance_hetzner::hetzner;
use open_compliance_hibob::hibob;
use open_compliance_hr::{bamboohr, deel, rippling};
use open_compliance_identity::{members, workspace_brand};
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
use open_compliance_remediation::remediation_tasks;
use open_compliance_render::render_connector;
use open_compliance_sentinelone::sentinelone;
use open_compliance_sentry::sentry;
use open_compliance_snowflake::snowflake;
use open_compliance_snyk::snyk;
use open_compliance_sophos_central::sophos_central;
use open_compliance_supabase::supabase;
use open_compliance_tailscale::tailscale;
use open_compliance_tenable_vm::tenable_vm;
use open_compliance_terraform::terraform;
use open_compliance_vercel::vercel;
use open_compliance_zendesk::zendesk;

pub use routes::{platform_routes, routes};

// These short-lived reads combine many work sources or catalog expressions.
// Compiling them can take seconds per request. Keep the setting inside the
// caller's transaction so the next user of the pooled connection is unaffected.
async fn skip_query_compilation(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(), AppError> {
    sqlx::query("SET LOCAL jit = off")
        .execute(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(())
}

// My work is one statement over every source, and PostgreSQL needs longer to plan it than to run it
// in a small workspace. It keeps such a plan for the connection only when told to: the plan does not
// depend on the parameters. The setting ends with the caller's transaction.
async fn reuse_query_plans(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<(), AppError> {
    sqlx::query("SET LOCAL plan_cache_mode = force_generic_plan")
        .execute(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(())
}
