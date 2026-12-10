mod approval_example;
mod deployment_check;
mod installation_cli;
mod logging;
mod ops_health;
mod ops_metrics;
#[cfg(test)]
mod recovery_tests;
mod route_guard_app;
mod setup_check;
#[cfg(test)]
mod test_support;

/// `open_compliance_core::oidc_store`, with the sign-in tests that drive the router.
mod oidc_store {
    pub(crate) use open_compliance_core::oidc_store::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_core::signin_throttle`, with the sign-in throttling tests that drive the
/// router.
mod signin_throttle {
    pub(crate) use open_compliance_core::signin_throttle::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_core::page_cursor`, with the paging tests that drive the router.
mod page_cursor {
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_core::people`, with the naming tests that drive the router.
mod people {
    #[cfg(test)]
    pub(crate) use open_compliance_core::people::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_connectors::connector_contract`, with the contract tests that need the
/// router's test helpers.
mod connector_contract {
    pub(crate) use open_compliance_connectors::connector_contract::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_connectors::connector_inventory`, with the inventory tests that hand the
/// router a GitHub connection.
mod connector_inventory {
    pub(crate) use open_compliance_connectors::connector_inventory::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_github::github_repositories`, with the selection tests that hand the router a
/// GitHub connection.
mod github_repositories {
    pub(crate) use open_compliance_github::github_repositories::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_github::github_routes`, with the GitHub route tests that hand the router a
/// GitHub connection, and their harness other modules' tests use.
mod github_routes {
    pub(crate) use open_compliance_github::github_routes::*;
    #[cfg(test)]
    use {
        crate::AppState, crate::access, crate::access::AccessPolicy,
        crate::github_transport::AppCredentials, crate::github_transport::GitHubTransport,
        crate::github_transport::Repository, crate::github_transport::SourceError,
        crate::github_transport::WindowCaptures, crate::github_window_store, axum::Json,
        axum::extract::State, axum::http::HeaderMap, axum::http::StatusCode, chrono::DateTime,
        chrono::Utc, std::num::NonZeroU64, std::time::Duration,
    };
    #[cfg(test)]
    pub(crate) mod tests;
}
/// `open_compliance_github::github_schedule`, with the catch-up tests that hand the router a
/// GitHub connection.
mod github_schedule {
    pub(crate) use open_compliance_github::github_schedule::*;
    #[cfg(test)]
    use {
        crate::AppState, crate::access, crate::collection_catch_up::CatchUpSettings,
        crate::collection_catch_up::Step, crate::collection_catch_up::WindowCollector,
        crate::github_approval::Outcome, crate::github_routes::Connection,
        crate::github_schedule_store as schedules, crate::github_schedule_store::Scope,
        crate::github_window_store as windows, axum::Json, axum::http::StatusCode,
        chrono::DateTime, chrono::Utc, std::time::Duration,
    };
    #[cfg(test)]
    mod catch_up_tests;
}
/// `open_compliance_github::github_tests`, with the settings tests that hand the router a GitHub
/// connection and read the test catalogue.
mod github_tests {
    pub(crate) use open_compliance_github::github_tests::*;
    #[cfg(test)]
    pub(crate) mod tests;
}

/// `open_compliance_google::google_routes`, with the Google Workspace tests that drive the router
/// with a connector configuration of their own or call handlers through the router's helper.
mod google_routes {
    pub(crate) use open_compliance_google::google_routes::*;
    #[cfg(test)]
    use {
        crate::AppState, crate::access, axum::Extension, axum::Form, axum::Json,
        axum::extract::State, axum::http::HeaderMap, axum::http::StatusCode, axum::http::header,
    };
    #[cfg(test)]
    mod tests;
}
mod azure_entra_groups;
/// `open_compliance_azure::azure`, with the Azure tests that call handlers through the router's
/// helper and read the records through router-package modules.
mod azure {
    pub(crate) use open_compliance_azure::azure::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_google_cloud::google_cloud`, with the Google Cloud tests that call handlers
/// through the router's helper and read the catalogue through a router-package module.
mod google_cloud {
    pub(crate) use open_compliance_google_cloud::google_cloud::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_email_domain::email_domain`, with the email domain tests that hand the router a
/// DNS resolver of their own.
mod email_domain {
    pub(crate) use open_compliance_email_domain::email_domain::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_slack::slack_connector`, with the Slack tests that call handlers through the
/// router's helper, and the fake Slack other modules' tests use.
mod slack_connector {
    pub(crate) use open_compliance_slack::slack_connector::*;
    #[cfg(test)]
    pub(crate) mod tests;
}
/// `open_compliance_aws::aws_connector`, with the AWS tests that call handlers through the
/// router's helper.
mod aws_connector {
    pub(crate) use open_compliance_aws::aws_connector::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_entra::entra`, with the Microsoft Entra ID tests that call handlers through
/// the router's helper.
mod entra {
    pub(crate) use open_compliance_entra::entra::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_okta::okta_connector`, with the Okta tests that call handlers through the
/// router's helper.
mod okta_connector {
    pub(crate) use open_compliance_okta::okta_connector::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_hr::rippling`, with the Rippling tests that call handlers through the
/// router's helper.
mod rippling {
    pub(crate) use open_compliance_hr::rippling::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_hr::bamboohr`, with the BambooHR tests that drive the router.
mod bamboohr {
    pub(crate) use open_compliance_hr::bamboohr::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_hr::deel`, with the Deel tests that drive the router.
mod deel {
    pub(crate) use open_compliance_hr::deel::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_jumpcloud::jumpcloud_connector`, with the JumpCloud tests that call handlers
/// through the router's helper.
mod jumpcloud_connector {
    pub(crate) use open_compliance_jumpcloud::jumpcloud_connector::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_supabase::supabase`, with the Supabase tests that call handlers through the
/// router's helper.
mod supabase {
    pub(crate) use open_compliance_supabase::supabase::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_vercel::vercel`, with the Vercel tests that call handlers through the
/// router's helper.
mod vercel {
    pub(crate) use open_compliance_vercel::vercel::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_cloudflare::cloudflare`, with the Cloudflare tests that call handlers through
/// the router's helper.
mod cloudflare {
    pub(crate) use open_compliance_cloudflare::cloudflare::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_netlify::netlify`, with the Netlify tests that call handlers through the
/// router's helper.
mod netlify {
    pub(crate) use open_compliance_netlify::netlify::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_heroku::heroku_connector`, with the Heroku router tests.
mod heroku_connector {
    pub(crate) use open_compliance_heroku::heroku_connector::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_render::render_connector`, with the Render router tests.
mod render_connector {
    pub(crate) use open_compliance_render::render_connector::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_digitalocean::digitalocean_connector`, with the DigitalOcean router tests.
mod digitalocean_connector {
    pub(crate) use open_compliance_digitalocean::digitalocean_connector::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_mongodb_atlas::mongodb_atlas_connector`, with the MongoDB Atlas router tests.
mod mongodb_atlas_connector {
    pub(crate) use open_compliance_mongodb_atlas::mongodb_atlas_connector::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_intune::intune`, with the Microsoft Intune tests that call handlers through
/// the router's helper.
mod intune {
    pub(crate) use open_compliance_intune::intune::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_jamf_pro::jamf_pro`, with the Jamf Pro tests that call handlers through the
/// router's helper.
mod jamf_pro {
    pub(crate) use open_compliance_jamf_pro::jamf_pro::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_kandji::kandji`, with the Kandji (Iru) tests that call handlers through the
/// router's helper.
mod kandji {
    pub(crate) use open_compliance_kandji::kandji::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_azure_devops::azure_devops`, with router tests for Azure DevOps routes.
mod azure_devops {
    pub(crate) use open_compliance_azure_devops::azure_devops::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_bitbucket::bitbucket`, with router tests for Bitbucket Cloud routes.
mod bitbucket {
    pub(crate) use open_compliance_bitbucket::bitbucket::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_gitlab::gitlab`, with router tests for GitLab routes.
mod gitlab {
    pub(crate) use open_compliance_gitlab::gitlab::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_crowdstrike_falcon::crowdstrike_falcon`, with the CrowdStrike Falcon tests
/// that drive the router.
mod crowdstrike_falcon {
    pub(crate) use open_compliance_crowdstrike_falcon::crowdstrike_falcon::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_microsoft_defender_endpoint::microsoft_defender_endpoint`, with the Microsoft
/// Defender for Endpoint tests that drive the router.
mod microsoft_defender_endpoint {
    pub(crate) use open_compliance_microsoft_defender_endpoint::microsoft_defender_endpoint::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_datadog::datadog`, with the Datadog tests that drive the router.
mod datadog {
    pub(crate) use open_compliance_datadog::datadog::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_knowbe4::knowbe4`, with the KnowBe4 tests that drive the router.
mod knowbe4 {
    pub(crate) use open_compliance_knowbe4::knowbe4::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_onepassword::onepassword`, with the 1Password tests that drive the router.
mod onepassword {
    pub(crate) use open_compliance_onepassword::onepassword::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_pagerduty::pagerduty_connector`, with the PagerDuty tests that drive the
/// router.
mod pagerduty_connector {
    pub(crate) use open_compliance_pagerduty::pagerduty_connector::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_jira::jira`, with the Jira Cloud + JSM tests that drive the router.
mod jira {
    pub(crate) use open_compliance_jira::jira::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_linear::linear`, with the Linear tests that drive the router.
mod linear {
    pub(crate) use open_compliance_linear::linear::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_snyk::snyk`, with the Snyk tests that drive the router.
mod snyk {
    pub(crate) use open_compliance_snyk::snyk::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_identity::api_tokens`, with the API token tests that drive the router.
mod api_tokens {
    pub(crate) use open_compliance_identity::api_tokens::*;
    #[cfg(test)]
    pub(crate) mod tests;
}
/// `open_compliance_controls::custom_rules`, with the custom rule tests that drive the router.
mod custom_rules {
    pub(crate) use open_compliance_controls::custom_rules::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::change_records`, with the non-code change register tests that drive
/// the router.
mod change_records {
    pub(crate) use open_compliance_controls::change_records::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::evidence_upload`, with the token evidence upload tests that drive
/// the router.
mod evidence_upload {
    pub(crate) use open_compliance_controls::evidence_upload::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_identity::members`, with the member tests that use the GitHub test harness.
pub mod members {
    pub use open_compliance_identity::members::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::control_register`, with the control register tests that drive the
/// router with other modules' test helpers, and the helpers other modules' tests use.
mod control_register {
    pub(crate) use open_compliance_controls::control_register::*;
    #[cfg(test)]
    use {
        crate::AppState, crate::access, crate::access::Role, axum::http::HeaderMap,
        axum::http::StatusCode, chrono::DateTime, chrono::NaiveDate, chrono::Utc,
    };
    /// `open_compliance_controls::control_register::starter_controls`, with the starter library
    /// tests that use the control register's test helpers.
    pub(crate) mod starter_controls {
        pub(crate) use open_compliance_controls::control_register::starter_controls::*;
        #[cfg(test)]
        mod tests;
    }
    /// `open_compliance_controls::control_register::evidence_items`, with the evidence item tests
    /// that adopt starter entries and link documents through the router.
    pub(crate) mod evidence_items {
        pub(crate) use open_compliance_controls::control_register::evidence_items::*;
        #[cfg(test)]
        mod tests;
    }
    #[cfg(test)]
    pub(crate) mod tests;
}
/// `open_compliance_controls::external_findings`, with the finding tests that drive the router,
/// and its report file module.
mod external_findings {
    pub(crate) use open_compliance_controls::external_findings::*;
    #[cfg(test)]
    use {crate::AppState, crate::access, crate::access::Role};
    #[cfg(test)]
    mod tests;
    /// `open_compliance_controls::external_findings::report_files`, with the report file tests that
    /// hand the router upload limits of their own and open the database the way the CLI does.
    pub(crate) mod report_files {
        pub(crate) use open_compliance_controls::external_findings::report_files::*;
        #[cfg(test)]
        use {
            crate::AppState, crate::access, crate::evidence_documents::settings::DocumentLimits,
            axum::Extension, axum::http::HeaderMap, axum::http::StatusCode,
            axum::response::Response,
        };
        #[cfg(test)]
        mod tests;
    }
}
/// `open_compliance_controls::framework_packs`, with the framework pack tests that use the control
/// register's test helpers.
mod framework_packs {
    pub(crate) use open_compliance_controls::framework_packs::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::check_review`, with the check review tests that seed the approval
/// example.
mod check_review {
    pub(crate) use open_compliance_controls::check_review::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::prowler_imports`, with the full-scan import acceptance tests that
/// drive the router, PostgreSQL, and `EvidenceStore`.
mod prowler_imports {
    pub(crate) use open_compliance_controls::prowler_imports::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::check_drafts`, with the draft tests that hand the router a provider
/// of their own.
mod check_drafts {
    pub(crate) use open_compliance_controls::check_drafts::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::evidence_documents`, with the document tests that hand the router
/// upload limits of their own.
mod evidence_documents {
    pub(crate) use open_compliance_controls::evidence_documents::*;
    #[cfg(test)]
    use {
        self::settings::DocumentLimits, crate::AppState, crate::access, crate::access::Role,
        crate::evidence_store, crate::evidence_store::EvidenceStore, crate::people::PersonRef,
        axum::Extension, axum::body::Bytes, axum::http::StatusCode, axum::response::Response,
        chrono::Utc,
    };
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::test_catalog`, with the catalogue tests that hand the router a GitHub
/// connection, and the helpers other modules' tests use.
mod test_catalog {
    pub(crate) use open_compliance_controls::test_catalog::*;
    #[cfg(test)]
    pub(crate) mod tests;
}
/// `open_compliance_controls::vulnerabilities`, with the vulnerability register tests that drive
/// the router.
mod vulnerabilities {
    pub(crate) use open_compliance_controls::vulnerabilities::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_remediation::remediation_tasks`, with the task tests that drive the router, and
/// the helpers other modules' tests use.
mod remediation_tasks {
    pub(crate) use open_compliance_remediation::remediation_tasks::*;
    #[cfg(test)]
    pub(crate) mod tests;
}
/// `open_compliance_audit::audit_engagement`, with the engagement tests that use the handoff
/// package's test helpers.
mod audit_engagement {
    pub(crate) use open_compliance_audit::audit_engagement::*;
    #[cfg(test)]
    use {
        crate::AppState, crate::access, crate::github_store, axum::http::StatusCode,
        chrono::NaiveDate, sha2::Digest, sha2::Sha256,
    };
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_audit::handoff_package`, with the router with package signing set up that
/// other modules' route tests use.
mod handoff_package {
    pub(crate) use open_compliance_audit::handoff_package::*;
    #[cfg(test)]
    mod signed_app;
    #[cfg(test)]
    pub(crate) use signed_app::signed_app;
}
/// `open_compliance_audit::platform_migration`, with the migration tests that drive the router.
mod platform_migration {
    pub(crate) use open_compliance_audit::platform_migration::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_audit::governance`, with the governance tests that drive the router.
mod governance {
    pub(crate) use open_compliance_audit::governance::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_audit::processing_activities`, with the processing register tests that drive
/// the router.
mod processing_activities {
    pub(crate) use open_compliance_audit::processing_activities::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_audit::incidents`, with the incident register tests that drive the router.
mod incidents {
    pub(crate) use open_compliance_audit::incidents::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_audit::trust_center`, with the Trust Center tests that drive the router.
mod trust_center {
    pub(crate) use open_compliance_audit::trust_center::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_audit::vendors`, with the vendor tests that use the control register's test
/// helpers and the GitHub test harness.
mod vendors {
    pub(crate) use open_compliance_audit::vendors::*;
    #[cfg(test)]
    use {
        crate::AppState, crate::access, crate::access::Member, crate::access::Role,
        crate::config::DueSoonWindow, crate::control_register::PAGE_SIZE,
        crate::control_register::TEXT_MAX, crate::control_register::TODAY_UTC,
        axum::http::StatusCode, chrono::Utc,
    };
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_audit::data_subject_requests`, with the DSR API integration tests that drive
/// the router.
mod data_subject_requests {
    pub(crate) use open_compliance_audit::data_subject_requests::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_audit::evidence_retention`, with the evidence retention, legal hold,
/// redaction, restricted export, withdrawal, and DSR erasure integration tests that drive the
/// router.
mod evidence_retention {
    pub(crate) use open_compliance_audit::evidence_retention::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_views::my_work`, with the work queue tests that use the control register's
/// test helpers, and the helpers other modules' tests use.
mod my_work {
    pub(crate) use open_compliance_views::my_work::*;
    #[cfg(test)]
    use {
        self::sources::SOURCES, crate::AppState, crate::access, crate::access::Role,
        crate::config::DueSoonWindow, crate::control_register::PAGE_SIZE,
        crate::control_register::TODAY_UTC,
    };
    #[cfg(test)]
    pub(crate) mod tests;
}
/// `open_compliance_views::notifications`, with the notification tests that use the control
/// register's test helpers.
mod notifications {
    pub(crate) use open_compliance_views::notifications::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_views::connector_coverage`, with the coverage tests that use the test
/// catalogue's test helpers.
mod connector_coverage {
    pub(crate) use open_compliance_views::connector_coverage::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_views::setup_checklist`, with the checklist tests that drive the router.
mod setup_checklist {
    pub(crate) use open_compliance_views::setup_checklist::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_connectors::checks`, with the check tests that drive the router.
mod checks {
    pub(crate) use open_compliance_connectors::checks::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_github::github_remediation`, with the remediation tests that drive the router.
mod github_remediation {
    pub(crate) use open_compliance_github::github_remediation::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_identity::assignment_members`, with the member picker tests that drive the
/// router.
mod assignment_members {
    pub(crate) use open_compliance_identity::assignment_members::*;
    #[cfg(test)]
    use {crate::AppState, crate::access, crate::access::Role, axum::http::StatusCode};
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_views::workspace_activity`, with the activity tests that drive the router.
mod workspace_activity {
    pub(crate) use open_compliance_views::workspace_activity::*;
    #[cfg(test)]
    use {crate::AppState, crate::access, axum::http::StatusCode};
    #[cfg(test)]
    mod tests;
}
use std::{
    any::Any,
    env,
    error::Error,
    fs::{self, File},
    io::{self, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use axum::{
    Extension, Json,
    extract::{
        DefaultBodyLimit, Path as RoutePath, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, header},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::{
    Postgres, Transaction,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tokio::net::TcpListener;
use utoipa::OpenApi;

use open_compliance_connectors::repository_scope::ScmDeploymentScope;
#[cfg(test)]
use open_compliance_connectors::{collection_catch_up, hr_roster};
#[cfg(test)]
use open_compliance_controls::check_review_store;
use open_compliance_controls::{connector_record, restore_drills};
#[cfg(test)]
use open_compliance_core::capabilities;
use open_compliance_core::{
    access, api_core, api_tokens::Scope, config, errors, evidence_store, installation_identity,
    limits, oidc_provider, route_guard, server_secret,
};
use open_compliance_github::{github_inventory, github_store, portable_bundle};
#[cfg(test)]
use open_compliance_github::{github_schedule_store, github_window_store};
use open_compliance_github_client::{github_approval, github_transport};
use open_compliance_google::google_schedule;
use open_compliance_identity::oidc_routes;
#[cfg(test)]
use open_compliance_views::test_catalog_view;
use open_compliance_views::{
    connector_inventory_routes, iso27001_isms, needs_attention, policy_reminders,
    test_catalog_routes, test_settings_routes,
};

use access::{AccessPolicy, Role};
use api_core::{ApiError, AppError, AppState, ErrorCode, valid_id};
use checks::{
    Check, CheckCursor, CheckDetail, CheckSummaries, Overview,
    export::{ExportRequest, finish_export, scoped_export},
};
use evidence_store::EvidenceStore;
use route_guard::{
    ADMINISTER, ADMINISTER_AND_ASSIGNED_WORK, ADMINISTER_AND_OWN_CONTROLS,
    ADMINISTER_OR_MANAGE_PROGRAM, ANY_INTERNAL_MEMBER, ANY_MEMBER, APPROVE, ASSIGNED_WORK, Admits,
    ApiRoutes, LEGAL_HOLD, MANAGE_PROGRAM, OWN_CONTROLS, PRIVACY, READ_CHECKS_OR_APPROVE,
    READ_DATA_SUBJECT_REQUESTS, READ_POLICIES, READ_PROWLER_IMPORTS, READ_RESTORE_DRILLS,
    READ_RETENTION, READ_TESTS, READ_VENDORS,
    Requirement::{Members, MembersOrPublicDemo, MembersRecordingRefusals, Public, Token},
    SET_TEST_SETTINGS,
};
pub use route_guard_app::app;

const DEFAULT_BIND: &str = "127.0.0.1:3000";

#[derive(OpenApi)]
#[openapi(
    paths(
        ops_health::health,
        ops_health::live,
        ops_health::ready,
        ops_metrics::public_endpoint,
        workspace_overview,
        list_check_summaries,
        check_detail,
        export_check,
        export_bundle,
        access::current_session,
        approval_example::switch::roster_list,
        approval_example::switch::switch,
        assignment_members::list,
        members::routes::list,
        members::routes::add,
        members::routes::reissue_code,
        members::routes::change_role,
        members::routes::deactivate,
        api_tokens::list,
        api_tokens::create,
        api_tokens::revoke,
        open_compliance_views::api_status::read,
        custom_rules::list,
        custom_rules::create,
        open_compliance_views::custom_rule_view::catalog,
        open_compliance_views::custom_rule_view::read,
        custom_rules::push,
        evidence_upload::control_choices,
        evidence_upload::evidence_request_choices,
        evidence_upload::upload_to_control,
        evidence_upload::upload_to_evidence_request,
        workspace_activity::list,
        workspace_activity::export,
        control_register::list,
        control_register::policies::list,
        control_register::policies::create,
        control_register::policies::detail,
        control_register::policies::history,
        control_register::policies::revise,
        control_register::policies::transitions::review,
        control_register::policies::transitions::publish,
        control_register::policies::acknowledgements::list_for_policy,
        control_register::policies::acknowledgements::assign,
        control_register::policies::acknowledgements::list_mine,
        control_register::policies::acknowledgements::detail,
        control_register::policies::acknowledgements::acknowledge,
        control_register::policies::transitions::submit,
        control_register::policies::governance::update,
        control_register::policies::governance::retire,
        control_register::policies::governance::record_review,
        control_register::policies::governance::review_due,
        control_register::policies::comparison::compare,
        control_register::policies::comparison::export,
        control_register::policies::links::required,
        control_register::policy_templates::list,
        control_register::policies::links::for_policy,
        control_register::policies::links::link,
        control_register::policies::links::unlink,
        control_register::policies::links::for_control,
        control_register::policies::audience::list_people,
        control_register::policies::audience::create_person,
        control_register::policies::audience::sync_people,
        control_register::policies::audience::mark_person_left,
        control_register::policies::audience::list_groups,
        control_register::policies::audience::create_group,
        control_register::policies::audience::add_group_members,
        control_register::policies::audience::remove_group_member,
        control_register::policies::audience::list_exclusions,
        control_register::policies::audience::create_exclusion,
        control_register::policies::audience::end_exclusion,
        control_register::policies::distribution::get_overview,
        control_register::policies::distribution::update_settings,
        control_register::policies::distribution::create_round,
        control_register::policies::distribution::get_round,
        control_register::policies::distribution::add_round_recipients,
        control_register::policies::distribution::reassign_recipient,
        control_register::policies::distribution::export_round,
        policy_reminders::remind_round,
        control_register::policies::timeline::get_timeline,
        control_register::policies::roster::get_roster,
        control_register::policies::roster::export_roster,
        control_register::applicability_statements::list,
        control_register::applicability_statements::create,
        control_register::applicability_statements::detail,
        control_register::applicability_statements::export::download,
        control_register::create,
        control_register::revisions::list,
        control_register::revisions::append,
        control_register::revisions::bulk_reassign_owner,
        control_register::evidence_links::for_receipt,
        control_register::evidence_links::list,
        control_register::evidence_links::attach,
        control_register::framework_references::list,
        control_register::framework_references::attach,
        control_register::program_scope::list,
        control_register::program_scope::create,
        control_register::program_scope::detail,
        control_register::program_scope::revisions::list,
        control_register::program_scope::revisions::append,
        control_register::program_scope::periods::retire,
        control_register::program_scope::periods::reenter,
        control_register::program_scope::periods::correct_first_day,
        control_register::program_scope::periods::coverage,
        control_register::program_scope::periods::open_work,
        control_register::program_risks::list,
        control_register::program_risks::read,
        control_register::program_risks::create,
        control_register::program_risks::revisions::list,
        control_register::program_risks::revisions::append,
        control_register::program_risks::treatment_controls::list,
        control_register::program_risks::treatment_controls::attach,
        control_register::program_risks::treatment_controls::unlink,
        control_register::program_risks::acceptances::propose,
        control_register::program_risks::acceptances::decide,
        control_register::program_risks::acceptances::accept_by_owner,
        control_register::scope_links::list,
        control_register::scope_links::attach,
        control_register::manual_evidence::list,
        control_register::manual_evidence::record,
        control_register::prowler::list,
        control_register::prowler::attach,
        control_register::evidence_requests::list,
        control_register::evidence_requests::readiness::list,
        control_register::evidence_requests::register::list,
        control_register::evidence_requests::register::reassign,
        control_register::evidence_requests::register::change_due_date,
        control_register::readiness::list,
        needs_attention::list,
        setup_checklist::read,
        control_register::evidence_requests::create,
        control_register::evidence_requests::submit,
        control_register::evidence_requests::detail,
        control_register::evidence_requests::review::record,
        control_register::evidence_requests::reassign::record,
        control_register::evidence_requests::files::upload,
        control_register::evidence_schedule::periods::list,
        control_register::evidence_schedule::periods::request,
        access::sign_in,
        access::sign_out,
        google_routes::start,
        google_routes::callback,
        google_routes::complete,
        google_routes::latest,
        google_routes::export,
        google_routes::screen::status,
        google_routes::screen::configure_schedule,
        google_routes::screen::decide,
        google_routes::screen::disconnect,
        slack_connector::routes::read,
        slack_connector::routes::start,
        slack_connector::routes::callback,
        slack_connector::routes::complete,
        slack_connector::routes::reschedule,
        slack_connector::routes::verify,
        slack_connector::routes::run_now,
        slack_connector::routes::disconnect,
        connector_record::export,
        oidc_routes::options,
        oidc_routes::start,
        oidc_routes::callback,
        github_routes::status,
        github_routes::coverage::read,
        github_routes::verify,
        github_routes::capture,
        github_routes::capture_window,
        github_repositories::routes::list,
        github_repositories::routes::verify,
        github_repositories::routes::decisions,
        github_tests::routes::list,
        github_tests::routes::run_now,
        github_tests::manifest::read,
        github_tests::manifest::convert,
        github_schedule::history,
        github_schedule::configure,
        github_remediation::history,
        github_remediation::assign,
        github_remediation::verify,
        remediation_tasks::list,
        remediation_tasks::assign,
        remediation_tasks::fix,
        remediation_tasks::verify,
        remediation_tasks::send_back,
        remediation_tasks::read,
        remediation_tasks::upload,
        remediation_tasks::due_dates,
        remediation_tasks::close,
        check_review::read,
        check_review::exceptions::read,
        check_review::exceptions::earlier,
        check_review::exceptions::readiness::list,
        check_review::exceptions::propose,
        check_review::exceptions::decide,
        check_review::exceptions::retest::link,
        check_review::exceptions::coverage::list,
        check_review::read_revision,
        check_review::disposition,
        check_review::request_follow_up,
        check_review::respond,
        check_review::resolve,
        external_findings::list,
        external_findings::create,
        external_findings::read,
        external_findings::record_report,
        external_findings::report_files::upload,
        external_findings::report_files::download,
        audit_engagement::list,
        audit_engagement::create,
        audit_engagement::period::preview,
        audit_engagement::candidates::list,
        audit_engagement::read,
        audit_engagement::github_window_sample::list,
        audit_engagement::github_window_sample::detail,
        audit_engagement::github_window_sample::attach,
        audit_engagement::revoke,
        audit_engagement::team::invite,
        audit_engagement::team::remove,
        audit_engagement::team::release,
        audit_engagement::team::extend,
        audit_engagement::team::complete,
        audit_engagement::team::reopen,
        audit_engagement::assurance::set,
        audit_engagement::added_evidence::add,
        audit_engagement::continuity::read,
        audit_engagement::read_check,
        audit_engagement::read_report,
        audit_engagement::read_report_file,
        audit_engagement::manual_evidence::read,
        audit_engagement::applicability_statement::read,
        audit_engagement::policies::get_engagement_policy,
        audit_engagement::policy_rosters::get_engagement_policy_roster,
        audit_engagement::policy_rosters::export_engagement_policy_roster,
        audit_engagement::feedback::list,
        audit_engagement::feedback::thread,
        audit_engagement::feedback::record,
        audit_engagement::handoff::export,
        evidence_documents::list,
        evidence_documents::upload,
        evidence_documents::detail,
        evidence_documents::upload_version,
        evidence_documents::download,
        evidence_documents::holders::delete_version,
        control_register::document_pins::list,
        control_register::document_pins::pin,
        control_register::evidence_items::list,
        control_register::evidence_items::add,
        control_register::evidence_items::revise,
        control_register::evidence_items::revisions,
        control_register::evidence_items::link_document,
        control_register::evidence_items::read_library_changes,
        control_register::evidence_items::apply_library_changes,
        audit_engagement::document_versions::download,
        audit_engagement::document_versions::withdraw,
        audit_engagement::export_restrictions::update_export_restrictions,
        audit_engagement::withdrawals::withdraw_check,
        audit_engagement::withdrawals::withdraw_report,
        evidence_retention::rules::overview,
        evidence_retention::rules::update_rule,
        evidence_retention::engine::preview,
        evidence_retention::holders::record_status,
        evidence_retention::engine::run_manual,
        evidence_retention::engine::list_tombstones,
        evidence_retention::legal_holds::list_holds,
        evidence_retention::legal_holds::place_hold,
        evidence_retention::legal_holds::release_hold,
        evidence_retention::redactions::list_document_redactions,
        evidence_retention::redactions::create_document_file_redaction,
        evidence_retention::redactions::create_document_text_redaction,
        evidence_retention::redactions::download_document_redaction,
        evidence_retention::redactions::list_check_redactions,
        evidence_retention::redactions::create_check_redaction,
        framework_packs::packs::list,
        framework_packs::packs::preview,
        framework_packs::packs::import,
        framework_packs::packs::set_activation,
        framework_packs::gaps::requirements,
        framework_packs::readiness::read,
        framework_packs::gaps::map,
        framework_packs::gaps::for_control,
        framework_packs::control_tests::read,
        check_drafts::read,
        check_drafts::generate,
        check_drafts::decide,
        my_work::list,
        my_work::list_group,
        my_work::bulk::bulk_assign_owner,
        my_work::bulk::bulk_move_due_date,
        setup_check::read,
        control_register::starter_controls::adoption::list,
        control_register::starter_controls::adoption::adopt,
        control_register::starter_controls::import::import,
        control_register::starter_controls::updates::read,
        control_register::starter_controls::updates::apply_update,
        connector_inventory_routes::list,
        connector_inventory_routes::validate,
        connector_inventory_routes::change_scope,
        connector_inventory_routes::rotate_secret_reference,
        connector_inventory_routes::disconnect,
        connector_inventory_routes::reconnect,
        notifications::routes::list,
        notifications::routes::send_test,
        email_domain::routes::list,
        email_domain::routes::add_domain,
        email_domain::routes::remove_domain,
        email_domain::routes::set_schedule,
        email_domain::routes::clear_schedule,
        email_domain::routes::run_now,
        test_catalog_routes::list,
        test_catalog_routes::read,
        test_settings_routes::change,
        connector_coverage::routes::read,
        vendors::list,
        vendors::catalog::list,
        vendors::create,
        vendors::detail,
        vendors::revisions,
        vendors::edit,
        vendors::answer_tier,
        vendors::approve,
        vendors::start_use,
        vendors::offboard,
        vendors::reviews::record,
        vendors::reviews::for_risk,
        vendors::questions::for_vendor,
        audit_engagement::handoff_history::list,
        handoff_package::routes::list,
        handoff_package::routes::rotate,
        google_cloud::routes::read,
        google_cloud::routes::verify,
        google_cloud::routes::run_now,
        google_cloud::routes::configure_schedule,
        azure::routes::read,
        azure::routes::verify,
        azure::routes::run_now,
        azure::routes::configure_schedule,
        aws_connector::routes::read,
        aws_connector::routes::verify,
        aws_connector::routes::run_now,
        aws_connector::routes::configure_schedule,
        entra::routes::read,
        entra::routes::run_now,
        entra::routes::configure_schedule,
        entra::routes::decide,
        okta_connector::routes::read,
        okta_connector::routes::run_now,
        okta_connector::routes::configure_schedule,
        okta_connector::routes::decide,
        rippling::routes::read,
        rippling::routes::joiners_and_leavers,
        rippling::routes::run_now,
        rippling::routes::configure_schedule,
        jumpcloud_connector::routes::read,
        jumpcloud_connector::routes::connect,
        jumpcloud_connector::routes::verify,
        jumpcloud_connector::routes::run_now,
        jumpcloud_connector::routes::configure_schedule,
        jumpcloud_connector::routes::disconnect,
        supabase::routes::read,
        supabase::routes::run_now,
        supabase::routes::configure_schedule,
        vercel::routes::read,
        vercel::routes::run_now,
        vercel::routes::configure_schedule,
        cloudflare::routes::read,
        cloudflare::routes::run_now,
        cloudflare::routes::configure_schedule,
        netlify::routes::read,
        netlify::routes::run_now,
        netlify::routes::configure_schedule,
        heroku_connector::routes::read,
        heroku_connector::routes::connect,
        heroku_connector::routes::verify,
        heroku_connector::routes::run_now,
        heroku_connector::routes::configure_schedule,
        heroku_connector::routes::disconnect,
        render_connector::routes::read,
        render_connector::routes::connect,
        render_connector::routes::verify,
        render_connector::routes::run_now,
        render_connector::routes::configure_schedule,
        render_connector::routes::disconnect,
        digitalocean_connector::routes::read,
        digitalocean_connector::routes::connect,
        digitalocean_connector::routes::verify,
        digitalocean_connector::routes::run_now,
        digitalocean_connector::routes::configure_schedule,
        digitalocean_connector::routes::disconnect,
        mongodb_atlas_connector::routes::read,
        mongodb_atlas_connector::routes::connect,
        mongodb_atlas_connector::routes::verify,
        mongodb_atlas_connector::routes::run_now,
        mongodb_atlas_connector::routes::configure_schedule,
        mongodb_atlas_connector::routes::disconnect,
        intune::routes::read,
        intune::routes::run_now,
        intune::routes::configure_schedule,
        jamf_pro::routes::read,
        jamf_pro::routes::run_now,
        jamf_pro::routes::configure_schedule,
        kandji::routes::read,
        kandji::routes::run_now,
        kandji::routes::configure_schedule,
        azure_devops::routes::read,
        azure_devops::routes::connect,
        azure_devops::routes::disconnect,
        azure_devops::routes::run_now,
        azure_devops::routes::configure_schedule,
        azure_devops::routes::decide_repository,
        azure_devops::routes::record_retrospective_approval,
        bitbucket::routes::read,
        bitbucket::routes::connect,
        bitbucket::routes::disconnect,
        bitbucket::routes::run_now,
        bitbucket::routes::configure_schedule,
        bitbucket::routes::decide_repository,
        bitbucket::routes::record_retrospective_approval,
        bitbucket::routes::record_manual_evidence,
        gitlab::routes::read,
        gitlab::routes::connect,
        gitlab::routes::disconnect,
        gitlab::routes::run_now,
        gitlab::routes::configure_schedule,
        gitlab::routes::decide_project,
        gitlab::routes::record_retrospective_approval,
        crowdstrike_falcon::routes::read,
        crowdstrike_falcon::routes::run_now,
        crowdstrike_falcon::routes::configure_schedule,
        microsoft_defender_endpoint::routes::read,
        microsoft_defender_endpoint::routes::run_now,
        microsoft_defender_endpoint::routes::configure_schedule,
        datadog::routes::read,
        datadog::routes::run_now,
        datadog::routes::configure_schedule,
        knowbe4::routes::read,
        knowbe4::routes::run_now,
        knowbe4::routes::configure_schedule,
        onepassword::routes::read,
        onepassword::routes::run_now,
        onepassword::routes::configure_schedule,
        pagerduty_connector::routes::read,
        pagerduty_connector::routes::run_now,
        pagerduty_connector::routes::configure_schedule,
        bamboohr::routes::read,
        bamboohr::routes::joiners_and_leavers,
        bamboohr::routes::run_now,
        bamboohr::routes::configure_schedule,
        deel::routes::read,
        deel::routes::joiners_and_leavers,
        deel::routes::run_now,
        deel::routes::configure_schedule,
        jira::routes::read,
        jira::routes::run_now,
        jira::routes::configure_schedule,
        linear::routes::read,
        linear::routes::run_now,
        linear::routes::configure_schedule,
        snyk::routes::read,
        snyk::routes::run_now,
        snyk::routes::configure_schedule,
        control_register::reviews::list,
        remediation_tasks::control_reviews::record,
        control_register::reviews::set_interval,
        platform_migration::routes::list,
        platform_migration::routes::create_upload,
        platform_migration::routes::append_upload_chunk,
        platform_migration::routes::delete_upload,
        platform_migration::routes::preview,
        platform_migration::routes::run,
        platform_migration::routes::detail,
        audit_engagement::governance_records::raise_nonconformity,
        governance::cadence::read,
        governance::cadence::update,
        governance::internal_audits::list,
        governance::internal_audits::create,
        governance::internal_audits::read,
        governance::internal_audits::list_revisions,
        governance::internal_audits::append_revision,
        governance::internal_audits::record_finding,
        governance::management_reviews::list,
        governance::management_reviews::create,
        governance::management_reviews::read,
        governance::management_reviews::list_revisions,
        governance::management_reviews::append_revision,
        governance::management_reviews::complete,
        governance::management_reviews::create_action,
        governance::management_reviews::complete_action,
        governance::nonconformities::list,
        governance::nonconformities::create,
        governance::nonconformities::read,
        governance::nonconformities::list_revisions,
        governance::nonconformities::append_revision,
        governance::nonconformities::record_effectiveness_review,
        processing_activities::routes::list,
        processing_activities::routes::create,
        processing_activities::routes::detail,
        processing_activities::routes::list_revisions,
        processing_activities::routes::revise,
        processing_activities::routes::record_review,
        processing_activities::routes::change_owner,
        processing_activities::routes::change_review_interval,
        processing_activities::routes::change_status,
        processing_activities::routes::list_dpia_screenings,
        processing_activities::routes::record_dpia_screening,
        processing_activities::routes::list_dpia_records,
        processing_activities::routes::record_dpia,
        processing_activities::routes::direct_export,
        processing_activities::routes::list_exports,
        processing_activities::routes::create_export,
        processing_activities::routes::download_export,
        processing_activities::routes::list_engagement_exports,
        processing_activities::routes::select_engagement_export,
        processing_activities::routes::remove_engagement_export,
        processing_activities::routes::download_engagement_export,
        change_records::routes::list,
        change_records::routes::create,
        change_records::routes::systems,
        change_records::routes::read_settings,
        change_records::routes::update_settings,
        change_records::routes::detail,
        change_records::routes::update,
        change_records::routes::submit,
        change_records::routes::approve,
        change_records::routes::reject,
        change_records::routes::implement,
        change_records::routes::close,
        change_records::csv_import::preview,
        change_records::csv_import::commit,
        change_records::automation::record,
        vulnerabilities::list,
        vulnerabilities::create,
        vulnerabilities::detail,
        vulnerabilities::history,
        vulnerabilities::update,
        vulnerabilities::closure::fix,
        vulnerabilities::closure::reopen,
        vulnerabilities::closure::propose_acceptance,
        vulnerabilities::closure::decide_acceptance,
        vulnerabilities::closure::propose_false_positive,
        vulnerabilities::closure::decide_false_positive,
        vulnerabilities::closure::select_for_reviewer,
        vulnerabilities::closure::unselect_for_reviewer,
        vulnerabilities::policy::read,
        vulnerabilities::policy::update,
        vulnerabilities::import::preview,
        vulnerabilities::import::apply,
        incidents::routes::list,
        incidents::routes::create,
        incidents::routes::get_settings,
        incidents::routes::update_settings,
        incidents::routes::list_follow_up_items,
        incidents::routes::detail,
        incidents::routes::update,
        incidents::routes::change_state,
        incidents::routes::change_owner,
        incidents::routes::change_severity,
        incidents::routes::list_timeline,
        incidents::routes::append_timeline,
        incidents::routes::upsert_breach,
        incidents::routes::close,
        incidents::routes::complete_follow_up,
        incidents::routes::pin_engagement,
        incidents::routes::unpin_engagement,
        incidents::routes::activity,
        data_subject_requests::list,
        data_subject_requests::create,
        data_subject_requests::detail,
        data_subject_requests::list_events,
        data_subject_requests::requester,
        data_subject_requests::update,
        data_subject_requests::change_owner,
        data_subject_requests::update_identity,
        data_subject_requests::pause_clock,
        data_subject_requests::resume_clock,
        data_subject_requests::extend_deadline,
        data_subject_requests::update_workflow,
        data_subject_requests::accept,
        data_subject_requests::reassign_system_task_owner,
        data_subject_requests::record_response,
        data_subject_requests::anonymise,
        data_subject_requests::run_retention,
        data_subject_requests::update_settings,
        data_subject_requests::export,
        data_subject_requests::select_for_engagement,
        data_subject_requests::remove_from_engagement,
        data_subject_requests::execute_erasure,
        trust_center::overview,
        trust_center::update_settings,
        trust_center::publish_document,
        trust_center::withdraw_document,
        trust_center::public_view,
        trust_center::public_download,
        installation_identity::get_identity,
        installation_identity::confirm_identity,
        restore_drills::list,
        restore_drills::read,
        restore_drills::record,
        restore_drills::list_for_control,
        restore_drills::attach_to_control,
        prowler_imports::routes::get_settings,
        prowler_imports::routes::update_settings,
        prowler_imports::routes::list_catalog,
        prowler_imports::routes::list_imports,
        prowler_imports::routes::import_scan,
        prowler_imports::routes::read_import,
        prowler_imports::routes::list_findings,
        prowler_imports::routes::get_finding_verification,
        prowler_imports::routes::download_source,
        prowler_imports::routes::list_framework_suggestions,
        prowler_imports::routes::decide_framework_suggestion,
        prowler_imports::routes::list_control_findings,
        control_register::iso27001_soa::routes::list,
        control_register::iso27001_soa::routes::create,
        control_register::iso27001_soa::routes::seed_from_adopted,
        control_register::iso27001_soa::routes::detail,
        control_register::iso27001_soa::routes::update,
        control_register::iso27001_soa::routes::approve,
        control_register::iso27001_soa::export::download,
        control_register::isms_objectives::list,
        control_register::isms_objectives::create,
        control_register::isms_objectives::update,
        control_register::program_risks::method::read,
        control_register::program_risks::method::upsert,
        control_register::program_risks::treatment_items::list,
        control_register::program_risks::treatment_items::create,
        control_register::program_risks::treatment_items::update,
        control_register::program_risks::snapshots::list,
        control_register::program_risks::snapshots::create,
        control_register::program_risks::snapshots::detail,
        control_register::program_risks::snapshots::export_download,
        audit_engagement::iso27001_soa::select,
        audit_engagement::iso27001_soa::remove,
        audit_engagement::iso27001_soa::read,
        audit_engagement::risk_snapshots::select,
        audit_engagement::risk_snapshots::remove,
        audit_engagement::risk_snapshots::read,
        iso27001_isms::read
    ),
    components(schemas(
        ops_health::Health,
        ApiError,
        ErrorCode,
        limits::ApiLimits,
        my_work::WorkState,
        my_work::WorkScope,
        my_work::bulk::WorkItemKey,
        my_work::bulk::BulkSkipReason,
        my_work::bulk::SkippedWorkItem,
        my_work::bulk::BulkWorkOutcome,
        my_work::bulk::BulkAssignWorkOwner,
        my_work::bulk::BulkMoveWorkDueDate,
        vendors::VendorView,
        incidents::ExerciseFilter,
        audit_engagement::handoff::Handoff,
        audit_engagement::document_versions::DownloadVariant,
        evidence_retention::EvidenceRetentionLimits,
        evidence_retention::LegalHoldStatusFilter,
        workspace_activity::LifecycleEventDetail,
        control_register::revisions::BulkReassignControlOwner,
        control_register::revisions::BulkControlOwnerOutcome,
        control_register::revisions::ReassignedControl,
        control_register::revisions::SkippedControlOwner,
        control_register::revisions::ControlOwnerSkipReason
    )),
    info(title = "Open Compliance API")
)]
struct Api;

/// Runs the command the arguments name, or the server when they name none.
pub async fn run() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments == ["check-deployment"] {
        let report = deployment_check::inspect().await;
        println!("{}", serde_json::to_string(&report)?);
        if !report.ready() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if arguments == ["check-deployment", "--live"] {
        let output = deployment_check::inspect_live().await;
        println!("{}", serde_json::to_string(&output)?);
        if !output.ready() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if arguments == ["healthcheck"] {
        if !deployment_check::container_health::healthy().await {
            std::process::exit(1);
        }
        return Ok(());
    }
    if arguments == ["verify-recovery"] {
        let report = deployment_check::recovery::inspect().await;
        println!("{}", serde_json::to_string(&report)?);
        if !report.ready() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if let Some(exit_code) = installation_cli::maybe_run(&arguments).await {
        if exit_code != 0 {
            std::process::exit(exit_code);
        }
        return Ok(());
    }
    if arguments == ["--print-openapi"] {
        test_catalog::ensure_shipped_valid()?;
        println!("{}", format_contract_pretty(contract()?)?);
        return Ok(());
    }
    if let [command, path] = arguments.as_slice()
        && command == "verify-bundle"
    {
        let file = io::BufReader::new(File::open(path)?);
        let result = portable_bundle::verify(file)
            .map_err(|error| io::Error::other(format!("{}: {error}", error.code())))?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    if let Some(command) = arguments.first()
        && command == "verify-handoff"
    {
        std::process::exit(handoff_package::verify::command(&arguments[1..]));
    }
    if let Some(command) = arguments.first()
        && command == "fetch-drata-snapshot"
    {
        std::process::exit(platform_migration::drata_fetch::run_cli(&arguments[1..]).await);
    }
    if let [command, path, digest] = arguments.as_slice()
        && command == "verify-google-directory"
    {
        let result = open_compliance_google_workspace::portable::verify(File::open(path)?, digest)?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    if let [command, path, digest] = arguments.as_slice()
        && command == "verify-connector-check"
    {
        let result = connector_contract::portable::verify_judged(
            File::open(path)?,
            digest,
            test_catalog::replayable_rules(),
            &test_catalog::replay_judges(),
        )?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    if let [command, receipt, source] = arguments.as_slice()
        && command == "verify-prowler-evidence"
    {
        let result = control_register::prowler::offline::verify_json(
            File::open(receipt)?,
            File::open(source)?,
        )?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    match arguments.as_slice() {
        [command] if command == "archive-evidence" => {
            let mut output = io::stdout().lock();
            required_evidence_store()?.archive(&mut output)?;
            output.flush()?;
            return Ok(());
        }
        [command, digest] if command == "restore-evidence" => {
            required_evidence_store()?.restore(io::stdin().lock(), digest)?;
            return Ok(());
        }
        _ => {}
    }

    let command = access_command(&arguments)?;
    test_catalog::ensure_shipped_valid()?;
    let prowler = if command.is_none() {
        control_register::prowler::configure()?
    } else {
        None
    };
    let due_soon = if command.is_none() {
        my_work::configure()?
    } else {
        None
    };
    let control_import = if command.is_none() {
        control_register::starter_controls::configure()?
    } else {
        None
    };
    let audit_access_window = if command.is_none() {
        audit_engagement::team::configure()?
    } else {
        None
    };
    if command.is_none() {
        vendors::tiering::require_valid()?;
        vendors::catalog::require_valid()?;
        vendors::questions::require_valid()?;
        open_compliance_connectors::lifecycle_catalog::require_valid()?;
        control_register::policy_templates::require_valid()?;
    }
    let runtime_access = if command.is_none() {
        Some(runtime_access_configuration()?)
    } else {
        None
    };
    let evidence_store = if runtime_access.is_some() {
        environment_evidence_store(true)?
    } else {
        None
    };
    let document_limits = if command.is_none() {
        Some(evidence_documents::settings::configure()?)
    } else {
        None
    };
    let migration_uploads = if command.is_none() {
        Some(platform_migration::uploads::configure()?)
    } else {
        None
    };
    let handoff_signing = if command.is_none() {
        handoff_package::signing::configure()?
    } else {
        None
    };
    let api_token_settings = if command.is_none() {
        Some(open_compliance_core::api_tokens::configure()?)
    } else {
        None
    };
    let sign_in_throttle = if command.is_none() {
        Some(signin_throttle::SignInThrottle::from_env()?)
    } else {
        None
    };
    let metrics_settings = if let Some(runtime) = runtime_access.as_ref() {
        Some(ops_metrics::configure(runtime.policy.public_demo)?)
    } else {
        None
    };

    let log_format = logging::LogFormat::configure()?;
    logging::init(log_format);
    let options = database_options()?;
    let pool = database_pool()
        .connect_with(options)
        .await
        .map_err(|_| io::Error::other("Could not connect to the configured PostgreSQL database"))?;
    open_compliance_migrations::MIGRATOR.run(&pool).await?;

    if let Some(command) = command {
        match command {
            AccessCommand::Issue {
                workspace,
                member,
                role,
                check,
            } => {
                println!(
                    "{}",
                    members::codes::issue_code(&pool, workspace, member, role, check).await?
                );
            }
            AccessCommand::Revoke { workspace, member } => {
                members::codes::revoke(&pool, workspace, member).await?
            }
            AccessCommand::Link {
                workspace,
                member,
                subject,
                role,
                check,
            } => {
                let issuer = config::setting("OPEN_COMPLIANCE_OIDC_ISSUER").ok_or_else(|| {
                    io::Error::other("configure the OIDC issuer before linking identities")
                })?;
                let mut tx = pool.begin().await?;
                access::grant(&mut tx, workspace, member, role, check).await?;
                members::store::link_identity(
                    &mut tx, workspace, member, &issuer, subject, None, check,
                )
                .await
                .map_err(|_| io::Error::other("could not link the configured OIDC identity"))?;
                tx.commit().await?;
            }
        }
        return Ok(());
    }

    if let Some(store) = &evidence_store {
        let digests = sqlx::query_scalar::<_, String>(
            "SELECT artifact_digest FROM github_change_captures
              WHERE artifact_digest IS NOT NULL AND tombstoned_at IS NULL
             UNION SELECT content_digest FROM evidence_document_versions
              WHERE tombstoned_at IS NULL
             UNION SELECT content_digest FROM external_finding_report_files
             UNION SELECT source_sha256 FROM prowler_scan_imports
              WHERE tombstoned_at IS NULL
             UNION SELECT redacted_content_digest FROM evidence_redactions
              WHERE redacted_content_digest IS NOT NULL AND tombstoned_at IS NULL",
        )
        .fetch_all(&pool)
        .await?;
        store.verify_references(digests).await.map_err(|_| {
            io::Error::other("The private evidence directory is missing required artifacts")
        })?;
    } else if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM github_change_captures
                         WHERE artifact_digest IS NOT NULL AND tombstoned_at IS NULL)
             OR EXISTS (SELECT 1 FROM evidence_document_versions WHERE tombstoned_at IS NULL)
             OR EXISTS (SELECT 1 FROM external_finding_report_files)
             OR EXISTS (SELECT 1 FROM prowler_scan_imports WHERE tombstoned_at IS NULL)
             OR EXISTS (SELECT 1 FROM evidence_redactions
                         WHERE redacted_content_digest IS NOT NULL AND tombstoned_at IS NULL)",
    )
    .fetch_one(&pool)
    .await?
    {
        return Err(io::Error::other(
            "OPEN_COMPLIANCE_EVIDENCE_DIRECTORY is required for this database",
        )
        .into());
    }

    let RuntimeAccess {
        policy: mut access,
        seed_demo,
        seed_example,
    } = runtime_access.expect("server access policy was validated before startup");
    let (oidc, github) = if seed_example {
        approval_example::seed(&pool, evidence_store.as_ref()).await?;
        access.approval_example = true;
        (None, None)
    } else {
        let oidc = oidc_routes::configure(&access, &pool)
            .await?
            .map(|(provider, policy)| {
                access.oidc = Some(policy);
                Arc::new(provider)
            });
        (
            oidc,
            github_routes::configure(&access, access.oidc.is_some())?.map(Arc::new),
        )
    };
    if let Some(connection) = github.as_deref() {
        github_inventory::load_at_startup(&pool, connection).await?;
    }
    let (rippling, bamboohr, deel) =
        open_compliance_hr::load_hr_connectors(&access, access.oidc.is_some())?;
    if seed_demo {
        checks::seed_demo(&pool).await?;
    }
    connector_contract::google::record_stored_runs(&pool).await?;

    let bind = env::var("APP_BIND").unwrap_or_else(|_| DEFAULT_BIND.into());
    let web_dist = env::var("WEB_DIST").unwrap_or_else(|_| "apps/web/dist".into());
    let listener = TcpListener::bind(bind).await?;
    tracing::info!(address = %listener.local_addr()?, "Listening");
    let metrics_listener = match metrics_settings.as_ref().and_then(|s| s.bind) {
        Some(address) => {
            let token = metrics_settings.as_ref().and_then(|s| s.token.clone());
            let listener = ops_metrics::MetricsListener::bind(address, token).await?;
            tracing::info!(address = %listener.local_addr()?, "Metrics listening");
            Some(listener)
        }
        None => None,
    };

    let state = AppState {
        pool,
        evidence_store,
        access,
        oidc,
        github: github.map(|connection| connection as Arc<dyn Any + Send + Sync>),
    };
    let identity =
        installation_identity::reconcile_on_startup(&state.pool, state.access.origin()).await?;
    if identity.collection_paused {
        tracing::warn!(
            mode = identity.mode.as_str(),
            restored_from_backup_at = ?identity.restored_from_backup_at,
            "Installation collection is paused until an administrator confirms this instance"
        );
    }
    if seed_example {
        approval_example::content::seed(&state).await?;
    }
    let scheduler = if github_routes::connection(&state).is_some() {
        let catch_up = github_schedule::settings()?;
        Some(tokio::spawn(github_schedule::run(state.clone(), catch_up)))
    } else {
        None
    };
    let evidence_schedule =
        tokio::spawn(control_register::evidence_schedule::job::run(state.clone()));
    let evidence_retention_job = tokio::spawn(evidence_retention::job::run(
        state.pool.clone(),
        state.evidence_store.clone(),
    ));
    let policy_distribution_schedule = tokio::spawn(
        control_register::policies::distribution::run_schedule(state.pool.clone()),
    );
    let dns = email_domain::system_resolver();
    let email_domains = tokio::spawn(email_domain::run_scheduled(
        state.pool.clone(),
        Arc::clone(&dns),
    ));
    let google = google_routes::Config::load(&state.access, state.oidc.is_some())?;
    if let Some(config) = google.as_deref()
        && let Some(user_ids) = config.legacy_user_ids()
    {
        google_routes::roster::seed_legacy(&state.pool, config.workspace(), user_ids).await?;
    }
    let google_scheduler = google
        .clone()
        .map(|config| tokio::spawn(google_schedule::run(state.clone(), config)));
    let google_cloud = google_cloud::Config::load(&state.access, state.oidc.is_some())?;
    let google_cloud_schedule = google_cloud
        .clone()
        .map(|config| tokio::spawn(google_cloud::schedule::run(state.pool.clone(), config)));
    let slack = slack_connector::Config::load(&state.access, state.oidc.is_some())?;
    let slack_schedule = slack
        .clone()
        .map(|config| tokio::spawn(slack_connector::schedule::run(state.pool.clone(), config)));
    let azure = azure::Config::load(&state.access, state.oidc.is_some())?;
    let aws = aws_connector::Config::load(state.access.public_demo, state.oidc.is_some())?;
    let aws_schedule = aws
        .clone()
        .map(|config| tokio::spawn(aws_connector::schedule(state.pool.clone(), config)));
    let entra = entra::Config::load(&state.access, state.oidc.is_some())?;
    entra::roster::apply_legacy_accounts_at_startup(
        &state.pool,
        entra.as_deref(),
        entra::legacy_accounts_setting_present(),
    )
    .await?;
    let entra_groups: Option<Arc<dyn azure::groups::GroupDirectory>> = entra
        .clone()
        .map(|config| Arc::new(azure_entra_groups::EntraGroupDirectory::new(config)) as _);
    let azure_schedule = azure.clone().map(|config| {
        tokio::spawn(azure::schedule::run(
            state.pool.clone(),
            config,
            entra_groups.clone(),
        ))
    });
    let entra_schedule = entra
        .clone()
        .map(|config| tokio::spawn(entra::schedule::run(state.pool.clone(), config)));
    let okta = okta_connector::Config::load(&state.access, state.oidc.is_some())?;
    let okta_schedule = okta
        .clone()
        .map(|config| tokio::spawn(okta_connector::schedule(state.pool.clone(), config)));
    let rippling_schedule = rippling
        .clone()
        .map(|config| tokio::spawn(rippling::schedule(state.pool.clone(), config)));
    let jumpcloud = jumpcloud_connector::Config::load(&state.access, state.oidc.is_some())?;
    let jumpcloud_schedule = jumpcloud.clone().map(|config| {
        tokio::spawn(jumpcloud_connector::schedule::run(
            state.pool.clone(),
            config,
        ))
    });
    let supabase = supabase::Config::load(&state.access, state.oidc.is_some())?;
    let supabase_schedule = supabase
        .clone()
        .map(|config| tokio::spawn(supabase::schedule(state.pool.clone(), config)));
    let vercel = vercel::Config::load(&state.access, state.oidc.is_some())?;
    let vercel_schedule = vercel
        .clone()
        .map(|config| tokio::spawn(vercel::schedule(state.pool.clone(), config)));
    let cloudflare = cloudflare::Config::load(&state.access, state.oidc.is_some())?;
    let cloudflare_schedule = cloudflare
        .clone()
        .map(|config| tokio::spawn(cloudflare::schedule(state.pool.clone(), config)));
    let netlify = netlify::Config::load(&state.access, state.oidc.is_some())?;
    let netlify_schedule = netlify
        .clone()
        .map(|config| tokio::spawn(netlify::schedule(state.pool.clone(), config)));
    let heroku = heroku_connector::Config::load(&state.access, state.oidc.is_some())?;
    let heroku_schedule = heroku
        .clone()
        .map(|config| tokio::spawn(heroku_connector::schedule(state.pool.clone(), config)));
    let render = render_connector::Config::load(&state.access, state.oidc.is_some())?;
    let render_schedule = render
        .clone()
        .map(|config| tokio::spawn(render_connector::schedule(state.pool.clone(), config)));
    let digitalocean = digitalocean_connector::Config::load(&state.access, state.oidc.is_some())?;
    let digitalocean_schedule = digitalocean
        .clone()
        .map(|config| tokio::spawn(digitalocean_connector::schedule(state.pool.clone(), config)));
    let mongodb_atlas = mongodb_atlas_connector::Config::load(&state.access, state.oidc.is_some())?;
    let mongodb_atlas_schedule = mongodb_atlas.clone().map(|config| {
        tokio::spawn(mongodb_atlas_connector::schedule(
            state.pool.clone(),
            config,
        ))
    });
    let intune = intune::Config::load(&state.access, state.oidc.is_some())?;
    let intune_schedule = intune
        .clone()
        .map(|config| tokio::spawn(intune::schedule(state.pool.clone(), config)));
    let jamf_pro = jamf_pro::Config::load(&state.access, state.oidc.is_some())?;
    let jamf_pro_schedule = jamf_pro
        .clone()
        .map(|config| tokio::spawn(jamf_pro::schedule(state.pool.clone(), config)));
    let kandji = kandji::Config::load(&state.access, state.oidc.is_some())?;
    let kandji_schedule = kandji
        .clone()
        .map(|config| tokio::spawn(kandji::schedule(state.pool.clone(), config)));
    let azure_devops = azure_devops::Config::load(&state.access, state.oidc.is_some())?;
    let azure_devops_schedule = azure_devops
        .clone()
        .map(|config| tokio::spawn(azure_devops::schedule(state.pool.clone(), config)));
    let bitbucket = bitbucket::Config::load(&state.access, state.oidc.is_some())?;
    let bitbucket_schedule = bitbucket
        .clone()
        .map(|config| tokio::spawn(bitbucket::schedule(state.pool.clone(), config)));
    let gitlab = gitlab::Config::load(&state.access, state.oidc.is_some())?;
    let gitlab_schedule = gitlab
        .clone()
        .map(|config| tokio::spawn(gitlab::schedule(state.pool.clone(), config)));
    let falcon = crowdstrike_falcon::Config::load(&state.access, state.oidc.is_some())?;
    let falcon_schedule = falcon
        .clone()
        .map(|config| tokio::spawn(crowdstrike_falcon::schedule(state.pool.clone(), config)));
    let defender = microsoft_defender_endpoint::Config::load(&state.access, state.oidc.is_some())?;
    let defender_schedule = defender.clone().map(|config| {
        let pool = state.pool.clone();
        tokio::spawn(microsoft_defender_endpoint::schedule(pool, config))
    });
    let datadog = datadog::Config::load(&state.access, state.oidc.is_some())?;
    let datadog_schedule = datadog
        .clone()
        .map(|config| tokio::spawn(datadog::schedule(state.pool.clone(), config)));
    let knowbe4 = knowbe4::Config::load(&state.access, state.oidc.is_some())?;
    let knowbe4_schedule = knowbe4
        .clone()
        .map(|config| tokio::spawn(knowbe4::schedule(state.pool.clone(), config)));
    let onepassword = onepassword::Config::load(&state.access, state.oidc.is_some())?;
    let onepassword_schedule = onepassword
        .clone()
        .map(|config| tokio::spawn(onepassword::schedule(state.pool.clone(), config)));
    let pagerduty = pagerduty_connector::Config::load(&state.access, state.oidc.is_some())?;
    let pagerduty_schedule = pagerduty
        .clone()
        .map(|config| tokio::spawn(pagerduty_connector::schedule(state.pool.clone(), config)));
    let bamboohr_schedule = bamboohr
        .clone()
        .map(|config| tokio::spawn(bamboohr::schedule(state.pool.clone(), config)));
    let deel_schedule = deel
        .clone()
        .map(|config| tokio::spawn(deel::schedule(state.pool.clone(), config)));
    let jira = jira::Config::load(&state.access, state.oidc.is_some())?;
    let jira_schedule = jira
        .clone()
        .map(|config| tokio::spawn(jira::schedule(state.pool.clone(), config)));
    let linear = linear::Config::load(&state.access, state.oidc.is_some())?;
    let linear_schedule = linear
        .clone()
        .map(|config| tokio::spawn(linear::schedule(state.pool.clone(), config)));
    let scm_scope = Arc::new(ScmDeploymentScope {
        github: github_routes::connection(&state).map(|connection| {
            (
                connection.workspace().to_owned(),
                connection.installation_id(),
            )
        }),
        azure_devops_workspace: azure_devops
            .as_deref()
            .map(|config| config.workspace().to_owned()),
        bitbucket_workspace: bitbucket
            .as_deref()
            .map(|config| config.workspace().to_owned()),
        gitlab_workspace: gitlab
            .as_deref()
            .map(|config| config.workspace().to_owned()),
    });
    let snyk = snyk::Config::load(&state.access, state.oidc.is_some())?;
    let snyk_schedule = snyk.clone().map(|config| {
        let active_scm = scm_scope.for_workspace(config.workspace());
        tokio::spawn(snyk::schedule(state.pool.clone(), config, active_scm))
    });
    let notifier_config = notifications::config::configure(state.access.origin())?;
    let notifier = notifier_config
        .clone()
        .map(|config| tokio::spawn(notifications::worker::run(state.clone(), config)));
    let metrics_server = metrics_listener.map(|listener| listener.spawn(state.clone()));
    let mut router = app(state, Path::new(&web_dist))
        .layer(Extension(dns))
        .layer(Extension(scm_scope));
    if let Some(public_metrics) = metrics_settings
        .as_ref()
        .and_then(ops_metrics::Settings::public_metrics)
    {
        router = router.layer(Extension(public_metrics));
    }
    if let Some(config) = notifier_config {
        router = router.layer(Extension(config));
    }
    if let Some(config) = google {
        router = router.layer(Extension(config));
    }
    if let Some(config) = google_cloud {
        router = router.layer(Extension(config));
    }
    if let Some(config) = slack {
        router = router.layer(Extension(config));
    }
    if let Some(scope) = prowler {
        router = router.layer(Extension(scope));
    }
    match check_drafts::provider::Provider::from_env() {
        Ok(Some(provider)) => router = router.layer(Extension(provider)),
        Ok(None) => {}
        Err(_) => tracing::warn!(
            "Follow-up request drafting is off because the model provider configuration is incomplete or unsafe"
        ),
    }
    if let Some(limits) = document_limits {
        router = router.layer(Extension(limits));
    }
    if let Some(config) = migration_uploads {
        router = router.layer(Extension(config));
    }
    if let Some(window) = due_soon {
        router = router.layer(Extension(window));
    }
    if let Some(limit) = control_import {
        router = router.layer(Extension(limit));
    }
    if let Some(window) = audit_access_window {
        router = router.layer(Extension(window));
    }
    if let Some(secret) = handoff_signing {
        router = router.layer(Extension(secret));
    }
    if let Some(settings) = api_token_settings {
        router = router.layer(Extension(settings));
    }
    if let Some(throttle) = sign_in_throttle {
        router = router.layer(Extension(throttle));
    }
    if let Some(config) = azure {
        router = router.layer(Extension(config));
    }
    if let Some(config) = aws {
        router = router.layer(Extension(config));
    }
    if let Some(config) = entra {
        router = router.layer(Extension(config));
    }
    if let Some(groups) = entra_groups {
        router = router.layer(Extension(groups));
    }
    if let Some(config) = okta {
        router = router.layer(Extension(config));
    }
    if let Some(config) = rippling {
        router = router.layer(Extension(config));
    }
    if let Some(config) = jumpcloud {
        router = router.layer(Extension(config));
    }
    if let Some(config) = supabase {
        router = router.layer(Extension(config));
    }
    if let Some(config) = vercel {
        router = router.layer(Extension(config));
    }
    if let Some(config) = cloudflare {
        router = router.layer(Extension(config));
    }
    if let Some(config) = netlify {
        router = router.layer(Extension(config));
    }
    if let Some(config) = heroku {
        router = router.layer(Extension(config));
    }
    if let Some(config) = render {
        router = router.layer(Extension(config));
    }
    if let Some(config) = digitalocean {
        router = router.layer(Extension(config));
    }
    if let Some(config) = mongodb_atlas {
        router = router.layer(Extension(config));
    }
    if let Some(config) = intune {
        router = router.layer(Extension(config));
    }
    if let Some(config) = jamf_pro {
        router = router.layer(Extension(config));
    }
    if let Some(config) = kandji {
        router = router.layer(Extension(config));
    }
    if let Some(config) = azure_devops {
        router = router.layer(Extension(config));
    }
    if let Some(config) = bitbucket {
        router = router.layer(Extension(config));
    }
    if let Some(config) = gitlab {
        router = router.layer(Extension(config));
    }
    if let Some(config) = falcon {
        router = router.layer(Extension(config));
    }
    if let Some(config) = defender {
        router = router.layer(Extension(config));
    }
    if let Some(config) = datadog {
        router = router.layer(Extension(config));
    }
    if let Some(config) = knowbe4 {
        router = router.layer(Extension(config));
    }
    if let Some(config) = onepassword {
        router = router.layer(Extension(config));
    }
    if let Some(config) = pagerduty {
        router = router.layer(Extension(config));
    }
    if let Some(config) = bamboohr {
        router = router.layer(Extension(config));
    }
    if let Some(config) = deel {
        router = router.layer(Extension(config));
    }
    if let Some(config) = jira {
        router = router.layer(Extension(config));
    }
    if let Some(config) = linear {
        router = router.layer(Extension(config));
    }
    if let Some(config) = snyk {
        router = router.layer(Extension(config));
    }
    let result = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await;
    if let Some(server) = metrics_server {
        server.shutdown().await;
    }
    if let Some(scheduler) = scheduler {
        scheduler.abort();
        let _ = scheduler.await;
    }
    evidence_schedule.abort();
    let _ = evidence_schedule.await;
    evidence_retention_job.abort();
    let _ = evidence_retention_job.await;
    policy_distribution_schedule.abort();
    let _ = policy_distribution_schedule.await;
    email_domains.abort();
    let _ = email_domains.await;
    if let Some(scheduler) = google_scheduler {
        scheduler.abort();
        let _ = scheduler.await;
    }
    if let Some(schedule) = google_cloud_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = slack_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(notifier) = notifier {
        notifier.abort();
        let _ = notifier.await;
    }
    if let Some(schedule) = azure_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = aws_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = entra_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = okta_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = rippling_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = jumpcloud_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = supabase_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = vercel_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = cloudflare_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = netlify_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = heroku_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = render_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = digitalocean_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = mongodb_atlas_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = intune_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = jamf_pro_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = kandji_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = azure_devops_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = bitbucket_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = gitlab_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = falcon_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = defender_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = datadog_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = knowbe4_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = onepassword_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = pagerduty_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = bamboohr_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = deel_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = jira_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = linear_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(schedule) = snyk_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    result?;
    Ok(())
}

struct RuntimeAccess {
    policy: AccessPolicy,
    seed_demo: bool,
    seed_example: bool,
}

fn runtime_access_configuration() -> io::Result<RuntimeAccess> {
    let seed_demo = env::var("DEMO_DATA").is_ok_and(|value| value == "true");
    let seed_example = approval_example::requested();
    let policy = AccessPolicy::new(
        &env::var("APP_ORIGIN").unwrap_or_else(|_| "http://127.0.0.1:3000".into()),
        seed_demo,
        env::var("PUBLIC_DEMO").is_ok_and(|value| value == "true"),
    )?;
    if seed_example {
        if seed_demo || policy.secure() {
            return Err(io::Error::other(
                "the approval example requires a private loopback HTTP origin",
            ));
        }
        approval_example::require_local_settings()?;
    }
    Ok(RuntimeAccess {
        policy,
        seed_demo,
        seed_example,
    })
}

/// The server's connection pool. A request that waits longer than the acquire timeout for a
/// connection fails, so no request may hold one while a client is still sending.
fn database_pool() -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
}

fn database_options() -> io::Result<PgConnectOptions> {
    let invalid_url = || io::Error::other("Invalid PostgreSQL connection URL");
    let source = match (
        env::var_os("DATABASE_URL"),
        env::var_os("DATABASE_URL_FILE"),
    ) {
        (Some(url), None) => url.into_string().map_err(|_| invalid_url())?,
        (None, Some(path)) => fs::read_to_string(path)
            .map_err(|_| io::Error::other("Could not read the PostgreSQL connection URL file"))?,
        _ => {
            return Err(io::Error::other(
                "Configure exactly one of DATABASE_URL or DATABASE_URL_FILE",
            ));
        }
    };
    let url = source
        .strip_suffix("\r\n")
        .or_else(|| source.strip_suffix('\n'))
        .unwrap_or(&source);
    if url.is_empty() || url.chars().any(char::is_control) {
        return Err(invalid_url());
    }
    Ok(url
        .parse::<PgConnectOptions>()
        .map_err(|_| invalid_url())?
        .options([("timezone", "UTC")]))
}

/// The private evidence store the commands and the check use: the one
/// `OPEN_COMPLIANCE_EVIDENCE_DIRECTORY` names or, in the approval example, its default directory.
fn configured_evidence_store() -> io::Result<Option<EvidenceStore>> {
    environment_evidence_store(false)
}

/// Only the app's own start creates the example's default directory (`create_example_default`).
fn environment_evidence_store(create_example_default: bool) -> io::Result<Option<EvidenceStore>> {
    let working_directory = approval_example::requested()
        .then(env::current_dir)
        .transpose()?;
    approval_example::evidence_store(
        env::var_os("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY"),
        working_directory.as_deref(),
        create_example_default,
    )
}

fn required_evidence_store() -> io::Result<EvidenceStore> {
    configured_evidence_store()?
        .ok_or_else(|| io::Error::other("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY is required"))
}

enum AccessCommand<'a> {
    Issue {
        workspace: &'a str,
        member: &'a str,
        role: Role,
        check: Option<&'a str>,
    },
    Revoke {
        workspace: &'a str,
        member: &'a str,
    },
    Link {
        workspace: &'a str,
        member: &'a str,
        subject: &'a str,
        role: Role,
        check: Option<&'a str>,
    },
}

fn access_command(arguments: &[String]) -> io::Result<Option<AccessCommand<'_>>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: open-compliance-api [--print-openapi | check-deployment [--live] | healthcheck | verify-recovery | instance-identity | confirm-instance <production|drill> | verify-bundle <path> | verify-handoff <package> [--fingerprint <fingerprint>] | fetch-drata-snapshot --output <file.tar.gz> [--region us|eu|apac | --base-url <url>] [--workspace-id <id>] [--token-file <path>] [--no-artifacts] | verify-google-directory <file> <sha256:digest> | verify-connector-check <file> <sha256:digest> | verify-prowler-evidence <receipt> <report> | archive-evidence | restore-evidence <sha256> | issue-access <workspace> <member> <operator|tester|participant> | issue-access <workspace> <member> reviewer [<check-id>] | revoke-access <workspace> <member> | link-oidc-identity <workspace> <member> <subject> <operator|tester|participant> | link-oidc-identity <workspace> <member> <subject> reviewer [<check-id>]]",
        )
    };
    let valid_subject = members::types::valid_subject;
    let standalone_role = |role: &str| match role {
        "operator" => Ok(Role::Operator),
        "reviewer" => Ok(Role::Reviewer),
        "tester" => Ok(Role::Tester),
        "participant" => Ok(Role::Participant),
        _ => Err(invalid()),
    };
    match arguments {
        [] => Ok(None),
        [verb, workspace, member, role]
            if verb == "issue-access" && valid_id(workspace) && valid_id(member) =>
        {
            Ok(Some(AccessCommand::Issue {
                workspace,
                member,
                role: standalone_role(role)?,
                check: None,
            }))
        }
        [verb, workspace, member, role, check]
            if verb == "issue-access"
                && role == "reviewer"
                && valid_id(workspace)
                && valid_id(member)
                && !check.is_empty() =>
        {
            Ok(Some(AccessCommand::Issue {
                workspace,
                member,
                role: Role::Reviewer,
                check: Some(check),
            }))
        }
        [verb, workspace, member]
            if verb == "revoke-access" && valid_id(workspace) && valid_id(member) =>
        {
            Ok(Some(AccessCommand::Revoke { workspace, member }))
        }
        [verb, workspace, member, subject, role]
            if verb == "link-oidc-identity"
                && valid_id(workspace)
                && valid_id(member)
                && valid_subject(subject) =>
        {
            Ok(Some(AccessCommand::Link {
                workspace,
                member,
                subject,
                role: standalone_role(role)?,
                check: None,
            }))
        }
        [verb, workspace, member, subject, role, check]
            if verb == "link-oidc-identity"
                && role == "reviewer"
                && !check.is_empty()
                && valid_id(workspace)
                && valid_id(member)
                && valid_subject(subject) =>
        {
            Ok(Some(AccessCommand::Link {
                workspace,
                member,
                subject,
                role: Role::Reviewer,
                check: Some(check),
            }))
        }
        _ => Err(invalid()),
    }
}

pub(crate) fn api_routes(access: &AccessPolicy) -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/health",
            route_guard::get(
                Public("probes readiness before anyone signs in"),
                ops_health::health,
            ),
        )
        .route(
            "/health/live",
            route_guard::get(
                Public("probes process liveness before anyone signs in"),
                ops_health::live,
            ),
        )
        .route(
            "/health/ready",
            route_guard::get(
                Public("probes readiness before anyone signs in"),
                ops_health::ready,
            ),
        )
        .route(
            "/metrics",
            route_guard::get(
                Public("opt-in Prometheus metrics; returns 404 unless enabled on the public listener with a token file"),
                ops_metrics::public_endpoint,
            ),
        )
        .route(
            "/installation/identity",
            route_guard::get(Members(ADMINISTER), installation_identity::get_identity)
                .post(Members(ADMINISTER), installation_identity::confirm_identity)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/recovery/drills",
            route_guard::get(Members(READ_RESTORE_DRILLS), restore_drills::list)
                .post(Members(ADMINISTER), restore_drills::record)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/recovery/drills/{id}",
            route_guard::get(Members(READ_RESTORE_DRILLS), restore_drills::read),
        )
        .route(
            "/connectors/google-workspace/runs/{id}/export",
            route_guard::post(Members(ADMINISTER), google_routes::export),
        )
        .route(
            "/connectors/google-workspace/start",
            route_guard::post_collecting(Members(ADMINISTER), google_routes::start),
        )
        .route(
            "/connectors/google-workspace/callback",
            route_guard::get(
                Public("Google returns the browser here; the next step re-checks the session"),
                google_routes::callback,
            ),
        )
        .route(
            "/connectors/google-workspace/complete",
            route_guard::post_collecting(Members(ADMINISTER), google_routes::complete)
                .presenting_refusals(google_routes::consent_not_allowed)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/connectors/google-workspace/latest",
            route_guard::get(Members(ADMINISTER), google_routes::latest),
        )
        .route(
            "/connectors/github",
            route_guard::get(Members(ADMINISTER), github_routes::status),
        )
        .route(
            "/connectors/google-workspace/status",
            route_guard::get(Members(ADMINISTER), google_routes::screen::status),
        )
        .route(
            "/connectors/google-workspace/schedule",
            route_guard::put(
                Members(ADMINISTER),
                google_routes::screen::configure_schedule,
            ),
        )
        .route(
            "/connectors/google-workspace/roster/{user_id}",
            route_guard::post(Members(ADMINISTER), google_routes::screen::decide),
        )
        .route(
            "/connectors/google-workspace/disconnect",
            route_guard::post_collecting(Members(ADMINISTER), google_routes::screen::disconnect),
        )
        .route(
            "/connectors/google-cloud",
            route_guard::get(Members(ADMINISTER), google_cloud::routes::read),
        )
        .route(
            "/connectors/google-cloud/verify",
            route_guard::post_collecting(Members(ADMINISTER), google_cloud::routes::verify),
        )
        .route(
            "/connectors/google-cloud/runs",
            route_guard::post_collecting(Members(ADMINISTER), google_cloud::routes::run_now),
        )
        .route(
            "/connectors/google-cloud/schedule",
            route_guard::put(
                Members(ADMINISTER),
                google_cloud::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/slack",
            route_guard::get(Members(ADMINISTER), slack_connector::routes::read),
        )
        .route(
            "/connectors/slack/start",
            route_guard::post_collecting(Members(ADMINISTER), slack_connector::routes::start),
        )
        .route(
            "/connectors/slack/callback",
            route_guard::get(
                Public("Slack returns the browser here; the next step re-checks the session"),
                slack_connector::routes::callback,
            ),
        )
        .route(
            "/connectors/slack/complete",
            route_guard::post_collecting(Members(ADMINISTER), slack_connector::routes::complete)
                .presenting_refusals(slack_connector::routes::install_not_allowed)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/connectors/slack/schedule",
            route_guard::post(Members(ADMINISTER), slack_connector::routes::reschedule),
        )
        .route(
            "/connectors/slack/verify",
            route_guard::post_collecting(Members(ADMINISTER), slack_connector::routes::verify),
        )
        .route(
            "/connectors/slack/run",
            route_guard::post_collecting(Members(ADMINISTER), slack_connector::routes::run_now),
        )
        .route(
            "/connectors/slack/disconnect",
            route_guard::post_collecting(Members(ADMINISTER), slack_connector::routes::disconnect),
        )
        .route(
            "/connectors/azure",
            route_guard::get(Members(ADMINISTER), azure::routes::read),
        )
        .route(
            "/connectors/azure/verify",
            route_guard::post_collecting(Members(ADMINISTER), azure::routes::verify),
        )
        .route(
            "/connectors/azure/runs",
            route_guard::post_collecting(Members(ADMINISTER), azure::routes::run_now),
        )
        .route(
            "/connectors/azure/schedule",
            route_guard::put(Members(ADMINISTER), azure::routes::configure_schedule)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/aws",
            route_guard::get(Members(ADMINISTER), aws_connector::routes::read),
        )
        .route(
            "/connectors/aws/verify",
            route_guard::post_collecting(Members(ADMINISTER), aws_connector::routes::verify),
        )
        .route(
            "/connectors/aws/runs",
            route_guard::post_collecting(Members(ADMINISTER), aws_connector::routes::run_now),
        )
        .route(
            "/connectors/aws/schedule",
            route_guard::post(
                Members(ADMINISTER),
                aws_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/entra",
            route_guard::get(Members(ADMINISTER), entra::routes::read),
        )
        .route(
            "/connectors/entra/runs",
            route_guard::post_collecting(Members(ADMINISTER), entra::routes::run_now),
        )
        .route(
            "/connectors/entra/schedule",
            route_guard::put(Members(ADMINISTER), entra::routes::configure_schedule)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/entra/roster/{objectId}",
            route_guard::post(Members(ADMINISTER), entra::routes::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/connectors/okta",
            route_guard::get(Members(ADMINISTER), okta_connector::routes::read),
        )
        .route(
            "/connectors/okta/runs",
            route_guard::post_collecting(Members(ADMINISTER), okta_connector::routes::run_now),
        )
        .route(
            "/connectors/okta/schedule",
            route_guard::post(
                Members(ADMINISTER),
                okta_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/okta/roster/{userId}",
            route_guard::post(Members(ADMINISTER), okta_connector::routes::decide),
        )
        .route(
            "/connectors/rippling",
            route_guard::get(Members(ADMINISTER), rippling::routes::read),
        )
        .route(
            "/connectors/rippling/joiners-and-leavers",
            route_guard::get(Members(ADMINISTER), rippling::routes::joiners_and_leavers),
        )
        .route(
            "/connectors/rippling/runs",
            route_guard::post_collecting(Members(ADMINISTER), rippling::routes::run_now),
        )
        .route(
            "/connectors/rippling/schedule",
            route_guard::post(Members(ADMINISTER), rippling::routes::configure_schedule),
        )
        .route(
            "/connectors/jumpcloud",
            route_guard::get(Members(ADMINISTER), jumpcloud_connector::routes::read),
        )
        .route(
            "/connectors/jumpcloud/connect",
            route_guard::post_collecting(Members(ADMINISTER), jumpcloud_connector::routes::connect),
        )
        .route(
            "/connectors/jumpcloud/verify",
            route_guard::post_collecting(Members(ADMINISTER), jumpcloud_connector::routes::verify),
        )
        .route(
            "/connectors/jumpcloud/runs",
            route_guard::post_collecting(Members(ADMINISTER), jumpcloud_connector::routes::run_now),
        )
        .route(
            "/connectors/jumpcloud/schedule",
            route_guard::post(
                Members(ADMINISTER),
                jumpcloud_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/jumpcloud/disconnect",
            route_guard::post_collecting(
                Members(ADMINISTER),
                jumpcloud_connector::routes::disconnect,
            ),
        )
        .route(
            "/connectors/supabase",
            route_guard::get(Members(ADMINISTER), supabase::routes::read),
        )
        .route(
            "/connectors/supabase/runs",
            route_guard::post_collecting(Members(ADMINISTER), supabase::routes::run_now),
        )
        .route(
            "/connectors/supabase/schedule",
            route_guard::post(Members(ADMINISTER), supabase::routes::configure_schedule),
        )
        .route(
            "/connectors/vercel",
            route_guard::get(Members(ADMINISTER), vercel::routes::read),
        )
        .route(
            "/connectors/vercel/runs",
            route_guard::post_collecting(Members(ADMINISTER), vercel::routes::run_now),
        )
        .route(
            "/connectors/vercel/schedule",
            route_guard::post(Members(ADMINISTER), vercel::routes::configure_schedule),
        )
        .route(
            "/connectors/cloudflare",
            route_guard::get(Members(ADMINISTER), cloudflare::routes::read),
        )
        .route(
            "/connectors/cloudflare/runs",
            route_guard::post_collecting(Members(ADMINISTER), cloudflare::routes::run_now),
        )
        .route(
            "/connectors/cloudflare/schedule",
            route_guard::post(Members(ADMINISTER), cloudflare::routes::configure_schedule),
        )
        .route(
            "/connectors/netlify",
            route_guard::get(Members(ADMINISTER), netlify::routes::read),
        )
        .route(
            "/connectors/netlify/runs",
            route_guard::post_collecting(Members(ADMINISTER), netlify::routes::run_now),
        )
        .route(
            "/connectors/netlify/schedule",
            route_guard::post(Members(ADMINISTER), netlify::routes::configure_schedule),
        )
        .route(
            "/connectors/heroku",
            route_guard::get(Members(ADMINISTER), heroku_connector::routes::read),
        )
        .route(
            "/connectors/heroku/connect",
            route_guard::post_collecting(Members(ADMINISTER), heroku_connector::routes::connect),
        )
        .route(
            "/connectors/heroku/verify",
            route_guard::post_collecting(Members(ADMINISTER), heroku_connector::routes::verify),
        )
        .route(
            "/connectors/heroku/runs",
            route_guard::post_collecting(Members(ADMINISTER), heroku_connector::routes::run_now),
        )
        .route(
            "/connectors/heroku/schedule",
            route_guard::post(
                Members(ADMINISTER),
                heroku_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/heroku/disconnect",
            route_guard::post(Members(ADMINISTER), heroku_connector::routes::disconnect),
        )
        .route(
            "/connectors/render",
            route_guard::get(Members(ADMINISTER), render_connector::routes::read),
        )
        .route(
            "/connectors/render/connect",
            route_guard::post_collecting(Members(ADMINISTER), render_connector::routes::connect),
        )
        .route(
            "/connectors/render/verify",
            route_guard::post_collecting(Members(ADMINISTER), render_connector::routes::verify),
        )
        .route(
            "/connectors/render/runs",
            route_guard::post_collecting(Members(ADMINISTER), render_connector::routes::run_now),
        )
        .route(
            "/connectors/render/schedule",
            route_guard::post(
                Members(ADMINISTER),
                render_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/render/disconnect",
            route_guard::post(Members(ADMINISTER), render_connector::routes::disconnect),
        )
        .route(
            "/connectors/digitalocean",
            route_guard::get(Members(ADMINISTER), digitalocean_connector::routes::read),
        )
        .route(
            "/connectors/digitalocean/connect",
            route_guard::post_collecting(
                Members(ADMINISTER),
                digitalocean_connector::routes::connect,
            ),
        )
        .route(
            "/connectors/digitalocean/verify",
            route_guard::post_collecting(
                Members(ADMINISTER),
                digitalocean_connector::routes::verify,
            ),
        )
        .route(
            "/connectors/digitalocean/runs",
            route_guard::post_collecting(
                Members(ADMINISTER),
                digitalocean_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/digitalocean/schedule",
            route_guard::post(
                Members(ADMINISTER),
                digitalocean_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/digitalocean/disconnect",
            route_guard::post(
                Members(ADMINISTER),
                digitalocean_connector::routes::disconnect,
            ),
        )
        .route(
            "/connectors/mongodb-atlas",
            route_guard::get(Members(ADMINISTER), mongodb_atlas_connector::routes::read),
        )
        .route(
            "/connectors/mongodb-atlas/connect",
            route_guard::post_collecting(
                Members(ADMINISTER),
                mongodb_atlas_connector::routes::connect,
            ),
        )
        .route(
            "/connectors/mongodb-atlas/verify",
            route_guard::post_collecting(
                Members(ADMINISTER),
                mongodb_atlas_connector::routes::verify,
            ),
        )
        .route(
            "/connectors/mongodb-atlas/runs",
            route_guard::post_collecting(
                Members(ADMINISTER),
                mongodb_atlas_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/mongodb-atlas/schedule",
            route_guard::post(
                Members(ADMINISTER),
                mongodb_atlas_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/mongodb-atlas/disconnect",
            route_guard::post(
                Members(ADMINISTER),
                mongodb_atlas_connector::routes::disconnect,
            ),
        )
        .route(
            "/connectors/intune",
            route_guard::get(Members(ADMINISTER), intune::routes::read),
        )
        .route(
            "/connectors/intune/runs",
            route_guard::post_collecting(Members(ADMINISTER), intune::routes::run_now),
        )
        .route(
            "/connectors/intune/schedule",
            route_guard::post(Members(ADMINISTER), intune::routes::configure_schedule),
        )
        .route(
            "/connectors/jamf-pro",
            route_guard::get(Members(ADMINISTER), jamf_pro::routes::read),
        )
        .route(
            "/connectors/jamf-pro/runs",
            route_guard::post_collecting(Members(ADMINISTER), jamf_pro::routes::run_now),
        )
        .route(
            "/connectors/jamf-pro/schedule",
            route_guard::post(Members(ADMINISTER), jamf_pro::routes::configure_schedule),
        )
        .route(
            "/connectors/kandji",
            route_guard::get(Members(ADMINISTER), kandji::routes::read),
        )
        .route(
            "/connectors/kandji/runs",
            route_guard::post_collecting(Members(ADMINISTER), kandji::routes::run_now),
        )
        .route(
            "/connectors/kandji/schedule",
            route_guard::post(Members(ADMINISTER), kandji::routes::configure_schedule),
        )
        .route(
            "/connectors/azure-devops",
            route_guard::get(Members(ADMINISTER), azure_devops::routes::read),
        )
        .route(
            "/connectors/azure-devops/connect",
            route_guard::post_collecting(Members(ADMINISTER), azure_devops::routes::connect),
        )
        .route(
            "/connectors/azure-devops/disconnect",
            route_guard::post(Members(ADMINISTER), azure_devops::routes::disconnect),
        )
        .route(
            "/connectors/azure-devops/runs",
            route_guard::post_collecting(Members(ADMINISTER), azure_devops::routes::run_now),
        )
        .route(
            "/connectors/azure-devops/schedule",
            route_guard::post(
                Members(ADMINISTER),
                azure_devops::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/azure-devops/repositories/{repositoryId}",
            route_guard::post(Members(ADMINISTER), azure_devops::routes::decide_repository),
        )
        .route(
            "/connectors/azure-devops/retrospective-approvals",
            route_guard::post(
                Members(ADMINISTER),
                azure_devops::routes::record_retrospective_approval,
            ),
        )
        .route(
            "/connectors/bitbucket",
            route_guard::get(Members(ADMINISTER), bitbucket::routes::read),
        )
        .route(
            "/connectors/bitbucket/connect",
            route_guard::post_collecting(Members(ADMINISTER), bitbucket::routes::connect),
        )
        .route(
            "/connectors/bitbucket/disconnect",
            route_guard::post(Members(ADMINISTER), bitbucket::routes::disconnect),
        )
        .route(
            "/connectors/bitbucket/runs",
            route_guard::post_collecting(Members(ADMINISTER), bitbucket::routes::run_now),
        )
        .route(
            "/connectors/bitbucket/schedule",
            route_guard::post(Members(ADMINISTER), bitbucket::routes::configure_schedule),
        )
        .route(
            "/connectors/bitbucket/repositories/{repositoryUuid}",
            route_guard::post(Members(ADMINISTER), bitbucket::routes::decide_repository),
        )
        .route(
            "/connectors/bitbucket/retrospective-approvals",
            route_guard::post(
                Members(ADMINISTER),
                bitbucket::routes::record_retrospective_approval,
            ),
        )
        .route(
            "/connectors/bitbucket/manual-evidence",
            route_guard::post(
                Members(ADMINISTER),
                bitbucket::routes::record_manual_evidence,
            ),
        )
        .route(
            "/connectors/gitlab",
            route_guard::get(Members(ADMINISTER), gitlab::routes::read),
        )
        .route(
            "/connectors/gitlab/connect",
            route_guard::post_collecting(Members(ADMINISTER), gitlab::routes::connect),
        )
        .route(
            "/connectors/gitlab/disconnect",
            route_guard::post(Members(ADMINISTER), gitlab::routes::disconnect),
        )
        .route(
            "/connectors/gitlab/runs",
            route_guard::post_collecting(Members(ADMINISTER), gitlab::routes::run_now),
        )
        .route(
            "/connectors/gitlab/schedule",
            route_guard::post(Members(ADMINISTER), gitlab::routes::configure_schedule),
        )
        .route(
            "/connectors/gitlab/projects/{projectId}",
            route_guard::post_collecting(Members(ADMINISTER), gitlab::routes::decide_project),
        )
        .route(
            "/connectors/gitlab/retrospective-approvals",
            route_guard::post(
                Members(ADMINISTER),
                gitlab::routes::record_retrospective_approval,
            ),
        )
        .route(
            "/connectors/crowdstrike-falcon",
            route_guard::get(Members(ADMINISTER), crowdstrike_falcon::routes::read),
        )
        .route(
            "/connectors/crowdstrike-falcon/runs",
            route_guard::post_collecting(
                Members(ADMINISTER),
                crowdstrike_falcon::routes::run_now,
            ),
        )
        .route(
            "/connectors/crowdstrike-falcon/schedule",
            route_guard::post(
                Members(ADMINISTER),
                crowdstrike_falcon::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/microsoft-defender-endpoint",
            route_guard::get(
                Members(ADMINISTER),
                microsoft_defender_endpoint::routes::read,
            ),
        )
        .route(
            "/connectors/microsoft-defender-endpoint/runs",
            route_guard::post_collecting(
                Members(ADMINISTER),
                microsoft_defender_endpoint::routes::run_now,
            ),
        )
        .route(
            "/connectors/microsoft-defender-endpoint/schedule",
            route_guard::post(
                Members(ADMINISTER),
                microsoft_defender_endpoint::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/datadog",
            route_guard::get(Members(ADMINISTER), datadog::routes::read),
        )
        .route(
            "/connectors/datadog/runs",
            route_guard::post_collecting(Members(ADMINISTER), datadog::routes::run_now),
        )
        .route(
            "/connectors/datadog/schedule",
            route_guard::post(Members(ADMINISTER), datadog::routes::configure_schedule),
        )
        .route(
            "/connectors/knowbe4",
            route_guard::get(Members(ADMINISTER), knowbe4::routes::read),
        )
        .route(
            "/connectors/knowbe4/runs",
            route_guard::post_collecting(Members(ADMINISTER), knowbe4::routes::run_now),
        )
        .route(
            "/connectors/knowbe4/schedule",
            route_guard::post(Members(ADMINISTER), knowbe4::routes::configure_schedule),
        )
        .route(
            "/connectors/onepassword",
            route_guard::get(Members(ADMINISTER), onepassword::routes::read),
        )
        .route(
            "/connectors/onepassword/runs",
            route_guard::post_collecting(Members(ADMINISTER), onepassword::routes::run_now),
        )
        .route(
            "/connectors/onepassword/schedule",
            route_guard::post(
                Members(ADMINISTER),
                onepassword::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/pagerduty",
            route_guard::get(Members(ADMINISTER), pagerduty_connector::routes::read),
        )
        .route(
            "/connectors/pagerduty/runs",
            route_guard::post_collecting(
                Members(ADMINISTER),
                pagerduty_connector::routes::run_now,
            ),
        )
        .route(
            "/connectors/pagerduty/schedule",
            route_guard::post(
                Members(ADMINISTER),
                pagerduty_connector::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/bamboohr",
            route_guard::get(Members(ADMINISTER), bamboohr::routes::read),
        )
        .route(
            "/connectors/bamboohr/joiners-and-leavers",
            route_guard::get(Members(ADMINISTER), bamboohr::routes::joiners_and_leavers),
        )
        .route(
            "/connectors/bamboohr/runs",
            route_guard::post_collecting(Members(ADMINISTER), bamboohr::routes::run_now),
        )
        .route(
            "/connectors/bamboohr/schedule",
            route_guard::post(Members(ADMINISTER), bamboohr::routes::configure_schedule),
        )
        .route(
            "/connectors/deel",
            route_guard::get(Members(ADMINISTER), deel::routes::read),
        )
        .route(
            "/connectors/deel/joiners-and-leavers",
            route_guard::get(Members(ADMINISTER), deel::routes::joiners_and_leavers),
        )
        .route(
            "/connectors/deel/runs",
            route_guard::post_collecting(Members(ADMINISTER), deel::routes::run_now),
        )
        .route(
            "/connectors/deel/schedule",
            route_guard::post(Members(ADMINISTER), deel::routes::configure_schedule),
        )
        .route(
            "/connectors/jira",
            route_guard::get(Members(ADMINISTER), jira::routes::read),
        )
        .route(
            "/connectors/jira/runs",
            route_guard::post_collecting(Members(ADMINISTER), jira::routes::run_now),
        )
        .route(
            "/connectors/jira/schedule",
            route_guard::post(Members(ADMINISTER), jira::routes::configure_schedule),
        )
        .route(
            "/connectors/linear",
            route_guard::get(Members(ADMINISTER), linear::routes::read),
        )
        .route(
            "/connectors/linear/runs",
            route_guard::post_collecting(Members(ADMINISTER), linear::routes::run_now),
        )
        .route(
            "/connectors/linear/schedule",
            route_guard::post(Members(ADMINISTER), linear::routes::configure_schedule),
        )
        .route(
            "/connectors/snyk",
            route_guard::get(Members(ADMINISTER), snyk::routes::read),
        )
        .route(
            "/connectors/snyk/runs",
            route_guard::post_collecting(Members(ADMINISTER), snyk::routes::run_now),
        )
        .route(
            "/connectors/snyk/schedule",
            route_guard::post(Members(ADMINISTER), snyk::routes::configure_schedule),
        )
        .route(
            "/connectors/inventory",
            route_guard::get(Members(ADMINISTER), connector_inventory_routes::list),
        )
        .route(
            "/connectors/inventory/{provider}/validate",
            route_guard::post_collecting(
                Members(ADMINISTER),
                connector_inventory_routes::validate,
            ),
        )
        .route(
            "/connectors/inventory/{provider}/scope",
            route_guard::put(
                Members(ADMINISTER),
                connector_inventory_routes::change_scope,
            ),
        )
        .route(
            "/connectors/inventory/{provider}/secret-reference",
            route_guard::put_collecting(
                Members(ADMINISTER),
                connector_inventory_routes::rotate_secret_reference,
            ),
        )
        .route(
            "/connectors/inventory/{provider}/disconnect",
            route_guard::post_collecting(
                Members(ADMINISTER),
                connector_inventory_routes::disconnect,
            ),
        )
        .route(
            "/connectors/inventory/{provider}/reconnect",
            route_guard::post(Members(ADMINISTER), connector_inventory_routes::reconnect),
        )
        .route(
            "/connectors/github/coverage",
            route_guard::get(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                github_routes::coverage::read,
            ),
        )
        .route(
            "/connectors/github/verify",
            route_guard::post_collecting(Members(ADMINISTER), github_routes::verify)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/repositories",
            route_guard::get(Members(ADMINISTER), github_repositories::routes::list),
        )
        .route(
            "/connectors/github/repositories/verify",
            route_guard::post_collecting(Members(ADMINISTER), github_repositories::routes::verify)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/repositories/decisions",
            route_guard::post(Members(ADMINISTER), github_repositories::routes::decisions)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/connectors/github/tests",
            route_guard::get(Members(ADMINISTER), github_tests::routes::list),
        )
        .route(
            "/connectors/github/tests/run",
            route_guard::post_collecting(Members(ADMINISTER), github_tests::routes::run_now)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/app-manifest",
            route_guard::get(Members(ADMINISTER), github_tests::manifest::read),
        )
        .route(
            "/connectors/github/app-manifest/conversions",
            route_guard::post_collecting(Members(ADMINISTER), github_tests::manifest::convert)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/capture",
            route_guard::post_collecting(Members(ADMINISTER), github_routes::capture)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/window",
            route_guard::post_collecting(Members(ADMINISTER), github_routes::capture_window)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/github/schedule",
            route_guard::get(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                github_schedule::history,
            )
            .post_collecting(Members(ADMINISTER), github_schedule::configure)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/remediations/github",
            route_guard::get(Members(MANAGE_PROGRAM), github_remediation::history)
                .post(Members(MANAGE_PROGRAM), github_remediation::assign)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/remediations/github/{id}/verify",
            route_guard::post_collecting(Members(MANAGE_PROGRAM), github_remediation::verify)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/remediations",
            route_guard::get(Members(ASSIGNED_WORK), remediation_tasks::list)
                .post(Members(MANAGE_PROGRAM), remediation_tasks::assign)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/remediations/due-dates",
            route_guard::get(Members(MANAGE_PROGRAM), remediation_tasks::due_dates),
        )
        .route(
            "/remediations/{id}",
            route_guard::get(Members(ASSIGNED_WORK), remediation_tasks::read),
        )
        .route(
            "/remediations/{id}/documents",
            route_guard::post(Members(ASSIGNED_WORK), remediation_tasks::upload),
        )
        .route(
            "/remediations/{id}/fix",
            route_guard::post(Members(ASSIGNED_WORK), remediation_tasks::fix)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/remediations/{id}/verify",
            route_guard::post(Members(MANAGE_PROGRAM), remediation_tasks::verify)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/remediations/{id}/send-back",
            route_guard::post(Members(MANAGE_PROGRAM), remediation_tasks::send_back)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/remediations/{id}/close",
            route_guard::post(Members(MANAGE_PROGRAM), remediation_tasks::close)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/checks/{id}/review",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::read,
            ),
        )
        .route(
            "/checks/{id}/exceptions",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::exceptions::read,
            )
            .post(Members(MANAGE_PROGRAM), check_review::exceptions::propose)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/checks/{id}/exceptions/earlier",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::exceptions::earlier,
            ),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/decision",
            route_guard::post(Members(APPROVE), check_review::exceptions::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/retest",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                check_review::exceptions::retest::link,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/covered-runs",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::exceptions::coverage::list,
            ),
        )
        .route(
            "/checks/{id}/review/revisions/{digest}",
            route_guard::get(
                Members(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer])),
                check_review::read_revision,
            ),
        )
        .route(
            "/checks/{id}/review/revisions/{digest}/control-links",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::evidence_links::for_receipt,
            ),
        )
        .route(
            "/checks/{id}/review/disposition",
            route_guard::post(
                Members(Admits::external(&[Role::Reviewer])),
                check_review::disposition,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/checks/{id}/review/follow-ups",
            route_guard::post(
                Members(Admits::external(&[Role::Reviewer])),
                check_review::request_follow_up,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/checks/{id}/review/follow-ups/{follow_up_id}/responses",
            route_guard::post(Members(MANAGE_PROGRAM), check_review::respond)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/checks/{id}/review/follow-ups/{follow_up_id}/resolve",
            route_guard::post(
                Members(Admits::external(&[Role::Reviewer])),
                check_review::resolve,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/external-findings",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Tester])),
                external_findings::list,
            )
            .post(Members(MANAGE_PROGRAM), external_findings::create)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/external-findings/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Tester])),
                external_findings::read,
            ),
        )
        .route(
            "/external-findings/{id}/reports",
            route_guard::post(
                Members(Admits::external(&[Role::Tester])),
                external_findings::record_report,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/external-findings/{id}/report-files",
            route_guard::post(
                Members(Admits::external(&[Role::Tester])),
                external_findings::report_files::upload,
            ),
        )
        .route(
            "/external-findings/{id}/reports/{report_id}/file",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Tester])),
                external_findings::report_files::download,
            ),
        )
        .route(
            "/audit-engagements",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::list,
            )
            .post(Members(MANAGE_PROGRAM), audit_engagement::create)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/audit-engagements/period-preview",
            route_guard::post(Members(MANAGE_PROGRAM), audit_engagement::period::preview)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/audit-engagements/evidence-candidates",
            route_guard::get(Members(MANAGE_PROGRAM), audit_engagement::candidates::list),
        )
        .route(
            "/audit-engagements/github-windows",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                audit_engagement::github_window_sample::list,
            ),
        )
        .route(
            "/audit-engagements/github-windows/{runId}",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                audit_engagement::github_window_sample::detail,
            ),
        )
        .route(
            "/audit-engagements/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::read,
            ),
        )
        .route(
            "/audit-engagements/{id}/github-window-sample",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                audit_engagement::github_window_sample::attach,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/audit-engagements/{id}/applicability-statement",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::applicability_statement::read,
            ),
        )
        .route(
            "/audit-engagements/{id}/policies/{policy_id}/revisions/{revision}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::policies::get_engagement_policy,
            ),
        )
        .route(
            "/audit-engagements/{id}/policy-rosters/{roster_id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::policy_rosters::get_engagement_policy_roster,
            ),
        )
        .route(
            "/audit-engagements/{id}/policy-rosters/{roster_id}/export",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::policy_rosters::export_engagement_policy_roster,
            ),
        )
        .route(
            "/audit-engagements/{id}/export",
            route_guard::post(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::handoff::export,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/audit-engagements/{id}/revoke",
            route_guard::post(Members(MANAGE_PROGRAM), audit_engagement::revoke)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/audit-engagements/{id}/reviewers",
            route_guard::post(Members(MANAGE_PROGRAM), audit_engagement::team::invite)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/audit-engagements/{id}/reviewers/{memberId}/remove",
            route_guard::post(Members(MANAGE_PROGRAM), audit_engagement::team::remove)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/audit-engagements/{id}/release",
            route_guard::post(Members(MANAGE_PROGRAM), audit_engagement::team::release)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/audit-engagements/{id}/access",
            route_guard::post(Members(MANAGE_PROGRAM), audit_engagement::team::extend)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/audit-engagements/{id}/complete",
            route_guard::post(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::team::complete,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/audit-engagements/{id}/reopen",
            route_guard::post(Members(MANAGE_PROGRAM), audit_engagement::team::reopen)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/audit-engagements/{id}/assurance",
            route_guard::post(Members(MANAGE_PROGRAM), audit_engagement::assurance::set)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/audit-engagements/{id}/evidence",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                audit_engagement::added_evidence::add,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/audit-engagements/{id}/continuity",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::continuity::read,
            ),
        )
        .route(
            "/audit-engagements/{id}/checks/{check_id}/revisions/{digest}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::read_check,
            ),
        )
        .route(
            "/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::read_report,
            ),
        )
        .route(
            "/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}/file",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::read_report_file,
            ),
        )
        .route(
            "/audit-engagements/{id}/controls/{control_id}/manual-evidence/{manual_evidence_id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::manual_evidence::read,
            ),
        )
        .route(
            "/audit-engagements/{id}/feedback",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::feedback::list,
            )
            .post(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::feedback::record,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/audit-engagements/{id}/feedback/{follow_up_id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::feedback::thread,
            ),
        )
        .route(
            "/overview",
            route_guard::get(
                MembersOrPublicDemo(OWN_CONTROLS.or(&[Role::Reviewer, Role::Tester])),
                workspace_overview,
            ),
        )
        .route(
            "/controls/reassign-owner",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::revisions::bulk_reassign_owner,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/revisions",
            route_guard::get(Members(OWN_CONTROLS), control_register::revisions::list)
                .post(Members(OWN_CONTROLS), control_register::revisions::append)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/reviews",
            route_guard::get(Members(OWN_CONTROLS), control_register::reviews::list)
                .post(
                    Members(OWN_CONTROLS),
                    remediation_tasks::control_reviews::record,
                )
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/review-interval",
            route_guard::put(
                Members(OWN_CONTROLS),
                control_register::reviews::set_interval,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/controls/{id}/evidence-links",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::evidence_links::list,
            )
            .post(
                Members(OWN_CONTROLS),
                control_register::evidence_links::attach,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/controls/{id}/manual-evidence",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::manual_evidence::list,
            )
            .post(
                Members(OWN_CONTROLS),
                control_register::manual_evidence::record,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/controls/{id}/restore-drills",
            route_guard::get(Members(OWN_CONTROLS), restore_drills::list_for_control)
                .post(Members(OWN_CONTROLS), restore_drills::attach_to_control)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/controls/{id}/evidence-periods",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::evidence_schedule::periods::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::evidence_schedule::periods::request,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/controls/{id}/framework-references",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::framework_references::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::framework_references::attach,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/scope",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::create,
            )
            .layer(DefaultBodyLimit::max(
                control_register::program_scope::BODY_LIMIT,
            )),
        )
        .route(
            "/program/scope/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::detail,
            ),
        )
        .route(
            "/program/scope/{id}/revisions",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::revisions::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::revisions::append,
            )
            .layer(DefaultBodyLimit::max(
                control_register::program_scope::BODY_LIMIT,
            )),
        )
        .route(
            "/program/scope/{id}/retirement",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::periods::retire,
            )
            .layer(DefaultBodyLimit::max(
                control_register::program_scope::BODY_LIMIT,
            )),
        )
        .route(
            "/program/scope/{id}/periods",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::periods::reenter,
            )
            .layer(DefaultBodyLimit::max(
                control_register::program_scope::BODY_LIMIT,
            )),
        )
        .route(
            "/program/scope/{id}/first-day",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::periods::correct_first_day,
            )
            .layer(DefaultBodyLimit::max(
                control_register::program_scope::BODY_LIMIT,
            )),
        )
        .route(
            "/program/scope/{id}/coverage",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::periods::coverage,
            ),
        )
        .route(
            "/program/scope/{id}/open-work",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::program_scope::periods::open_work,
            ),
        )
        .route(
            "/controls/{id}/prowler-evidence",
            route_guard::get(Members(OWN_CONTROLS), control_register::prowler::list)
                .post(Members(OWN_CONTROLS), control_register::prowler::attach)
                .layer(DefaultBodyLimit::max(control_register::prowler::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/scope-links",
            route_guard::get(Members(OWN_CONTROLS), control_register::scope_links::list)
                .post(
                    Members(MANAGE_PROGRAM),
                    control_register::scope_links::attach,
                )
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/risks",
            route_guard::get(
                Members(ANY_INTERNAL_MEMBER),
                control_register::program_risks::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/program/risks/{id}",
            route_guard::get(
                Members(ANY_INTERNAL_MEMBER),
                control_register::program_risks::read,
            ),
        )
        .route(
            "/program/risks/{id}/revisions",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::revisions::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::revisions::append,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/program/risks/{id}/acceptances",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::acceptances::propose,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/risks/{id}/acceptances/{acceptance_id}/decision",
            route_guard::post(
                Members(APPROVE),
                control_register::program_risks::acceptances::decide,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/risks/{id}/owner-acceptance",
            route_guard::post(
                Members(ANY_INTERNAL_MEMBER),
                control_register::program_risks::acceptances::accept_by_owner,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/risks/{id}/treatment-controls",
            route_guard::get(
                Members(ANY_INTERNAL_MEMBER),
                control_register::program_risks::treatment_controls::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::treatment_controls::attach,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/risks/{id}/treatment-controls/{link_id}/unlink",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::treatment_controls::unlink,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/applicability-statements",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::applicability_statements::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::applicability_statements::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_3M)),
        )
        .route(
            "/program/applicability-statements/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::applicability_statements::detail,
            ),
        )
        .route(
            "/program/applicability-statements/{id}/export",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::applicability_statements::export::download,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/controls/{id}/evidence-requests",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::evidence_requests::list,
            )
            .post(
                Members(OWN_CONTROLS),
                control_register::evidence_requests::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}/submit",
            route_guard::post(
                Members(ASSIGNED_WORK.or(&[Role::Participant])),
                control_register::evidence_requests::submit,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}",
            route_guard::get(
                Members(ASSIGNED_WORK.or(&[Role::Participant])),
                control_register::evidence_requests::detail,
            ),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}/review",
            route_guard::post(
                Members(OWN_CONTROLS),
                control_register::evidence_requests::review::record,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}/reassign",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::evidence_requests::reassign::record,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}/documents",
            route_guard::post(
                Members(ASSIGNED_WORK.or(&[Role::Participant])),
                control_register::evidence_requests::files::upload,
            ),
        )
        .route(
            "/program/policies",
            route_guard::get(Members(READ_POLICIES), control_register::policies::list)
                .post(Members(MANAGE_PROGRAM), control_register::policies::create)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/program/policies/{id}",
            route_guard::get(Members(READ_POLICIES), control_register::policies::detail),
        )
        .route(
            "/program/policies/{id}/revisions",
            route_guard::get(Members(READ_POLICIES), control_register::policies::history)
                .post(Members(MANAGE_PROGRAM), control_register::policies::revise)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/review",
            route_guard::post(
                Members(APPROVE),
                control_register::policies::transitions::review,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/publish",
            route_guard::post(
                Members(APPROVE),
                control_register::policies::transitions::publish,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/acknowledgements",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::acknowledgements::list_for_policy,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::policies::acknowledgements::assign,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policies/review-due",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::policies::governance::review_due,
            ),
        )
        .route(
            "/program/policies/{id}/governance",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::governance::update,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policies/{id}/retire",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::governance::retire,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policies/{id}/periodic-reviews",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::governance::record_review,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/policies/{id}/comparison",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::comparison::compare,
            ),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/submit",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::transitions::submit,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/export",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::comparison::export,
            ),
        )
        .route(
            "/program/policies/required",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::policies::links::required,
            ),
        )
        .route(
            "/program/policies/templates",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::policy_templates::list,
            ),
        )
        .route(
            "/program/policies/{id}/controls",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::links::for_policy,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::policies::links::link,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policies/{id}/controls/{link_id}/unlink",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::links::unlink,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policy-audience/people",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::list_people,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::create_person,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/program/policy-audience/people/sync",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::sync_people,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policy-audience/people/{person_id}/leave",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::mark_person_left,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/program/policy-audience/groups",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::list_groups,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::create_group,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/policy-audience/groups/{group_id}/members",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::add_group_members,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/policy-audience/groups/{group_id}/members/{person_id}",
            route_guard::delete(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::remove_group_member,
            ),
        )
        .route(
            "/program/policy-audience/exclusions",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::list_exclusions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::create_exclusion,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/program/policy-audience/exclusions/{exclusion_id}/end",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::audience::end_exclusion,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/policies/{id}/distribution",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::distribution::get_overview,
            ),
        )
        .route(
            "/program/policies/{id}/distribution/settings",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                control_register::policies::distribution::update_settings,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/policies/{id}/distribution/rounds",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::distribution::create_round,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/policies/{id}/distribution/rounds/{round_id}",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::distribution::get_round,
            ),
        )
        .route(
            "/program/policies/{id}/distribution/rounds/{round_id}/recipients",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::distribution::add_round_recipients,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/policies/{id}/distribution/rounds/{round_id}/recipients/{recipient_id}/reassign",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::policies::distribution::reassign_recipient,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/program/policies/{id}/distribution/rounds/{round_id}/export",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::distribution::export_round,
            ),
        )
        .route(
            "/program/policies/{id}/distribution/rounds/{round_id}/remind",
            route_guard::post(Members(MANAGE_PROGRAM), policy_reminders::remind_round)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/policies/{id}/timeline",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::timeline::get_timeline,
            ),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/roster",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::roster::get_roster,
            ),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/roster/export",
            route_guard::get(
                Members(READ_POLICIES),
                control_register::policies::roster::export_roster,
            ),
        )
        .route(
            "/controls/{id}/policies",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::policies::links::for_control,
            ),
        )
        .route(
            "/policy-acknowledgements",
            route_guard::get(
                Members(Admits::external(&[Role::Participant])),
                control_register::policies::acknowledgements::list_mine,
            ),
        )
        .route(
            "/policy-acknowledgements/{id}",
            route_guard::get(
                Members(Admits::external(&[Role::Participant])),
                control_register::policies::acknowledgements::detail,
            ),
        )
        .route(
            "/policy-acknowledgements/{id}/acknowledge",
            route_guard::post(
                Members(Admits::external(&[Role::Participant])),
                control_register::policies::acknowledgements::acknowledge,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/workspace/evidence-requests",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::evidence_requests::register::list,
            ),
        )
        .route(
            "/workspace/evidence-requests/reassign",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::evidence_requests::register::reassign,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/workspace/evidence-requests/due-date",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::evidence_requests::register::change_due_date,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/workspace/readiness/evidence-requests",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::evidence_requests::readiness::list,
            ),
        )
        .route(
            "/workspace/readiness/control-evidence",
            route_guard::get(Members(MANAGE_PROGRAM), control_register::readiness::list),
        )
        .route(
            "/workspace/readiness/needs-attention",
            route_guard::get(Members(MANAGE_PROGRAM), needs_attention::list),
        )
        .route(
            "/workspace/setup-checklist",
            route_guard::get(Members(MANAGE_PROGRAM), setup_checklist::read),
        )
        .route(
            "/workspace/readiness/exceptions",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                check_review::exceptions::readiness::list,
            ),
        )
        .route(
            "/workspace/members",
            route_guard::get(Members(OWN_CONTROLS), assignment_members::list),
        )
        .route(
            "/members",
            route_guard::get(Members(ADMINISTER), members::routes::list)
                .post(Members(ADMINISTER), members::routes::add)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/members/{member_id}/access-code",
            route_guard::post(Members(ADMINISTER), members::routes::reissue_code)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/members/{member_id}/role",
            route_guard::post(Members(ADMINISTER), members::routes::change_role)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/members/{member_id}/deactivate",
            route_guard::post(Members(ADMINISTER), members::routes::deactivate)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/api-tokens",
            route_guard::get(Members(ADMINISTER), api_tokens::list)
                .post(Members(ADMINISTER), api_tokens::create)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/api-tokens/{token_id}/revoke",
            route_guard::post(Members(ADMINISTER), api_tokens::revoke)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/v1/status",
            route_guard::get(
                Token(Scope::ReadStatus),
                open_compliance_views::api_status::read,
            ),
        )
        .route(
            "/custom-rules",
            route_guard::get(Members(ADMINISTER_OR_MANAGE_PROGRAM), custom_rules::list)
                .post(Members(MANAGE_PROGRAM), custom_rules::create)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/custom-rules/{ruleId}",
            route_guard::get(
                Members(READ_TESTS),
                open_compliance_views::custom_rule_view::read,
            ),
        )
        .route(
            "/v1/custom-rules/{ruleId}/results",
            route_guard::post(Token(Scope::PushResults), custom_rules::push)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/api-tokens/upload-targets/controls",
            route_guard::get(
                Members(ADMINISTER_AND_OWN_CONTROLS),
                evidence_upload::control_choices,
            ),
        )
        .route(
            "/api-tokens/upload-targets/evidence-requests",
            route_guard::get(
                Members(ADMINISTER_AND_ASSIGNED_WORK),
                evidence_upload::evidence_request_choices,
            ),
        )
        .route(
            "/v1/controls/{controlId}/files",
            route_guard::post(
                Token(Scope::UploadEvidence),
                evidence_upload::upload_to_control,
            ),
        )
        .route(
            "/v1/evidence-requests/{evidenceRequestId}/files",
            route_guard::post(
                Token(Scope::UploadEvidence),
                evidence_upload::upload_to_evidence_request,
            ),
        )
        .route(
            "/workspace/activity",
            route_guard::get(Members(ADMINISTER), workspace_activity::list),
        )
        .route(
            "/workspace/activity/export",
            route_guard::get(Members(ADMINISTER), workspace_activity::export),
        )
        .route(
            "/workspace/setup-check",
            route_guard::get(Members(ADMINISTER), setup_check::read),
        )
        .route(
            "/documents",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::list,
            )
            .post(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::upload,
            ),
        )
        .route(
            "/documents/{id}",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::detail,
            ),
        )
        .route(
            "/documents/{id}/versions",
            route_guard::post(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::upload_version,
            ),
        )
        .route(
            "/documents/{id}/versions/{version}/download",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_documents::download,
            ),
        )
        .route(
            "/documents/{id}/versions/{version}",
            route_guard::delete(
                MembersRecordingRefusals(MANAGE_PROGRAM),
                evidence_documents::holders::delete_version,
            ),
        )
        .route(
            "/controls/{id}/document-pins",
            route_guard::get(Members(OWN_CONTROLS), control_register::document_pins::list)
                .post(Members(OWN_CONTROLS), control_register::document_pins::pin)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/controls/{id}/evidence-items",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::evidence_items::list,
            )
            .post(Members(OWN_CONTROLS), control_register::evidence_items::add)
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/evidence-items/library-changes",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::evidence_items::read_library_changes,
            )
            .post(
                Members(OWN_CONTROLS),
                control_register::evidence_items::apply_library_changes,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/evidence-items/{item}/revisions",
            route_guard::get(
                Members(OWN_CONTROLS),
                control_register::evidence_items::revisions,
            )
            .post(
                Members(OWN_CONTROLS),
                control_register::evidence_items::revise,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/evidence-items/{item}/documents",
            route_guard::post(
                Members(OWN_CONTROLS),
                control_register::evidence_items::link_document,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/audit-engagements/{id}/documents/{document_id}/versions/{version}/download",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::document_versions::download,
            ),
        )
        .route(
            "/audit-engagements/{id}/documents/{document_id}/versions/{version}/withdraw",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                audit_engagement::document_versions::withdraw,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/audit-engagements/{id}/export-restrictions",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                audit_engagement::export_restrictions::update_export_restrictions,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/audit-engagements/{id}/checks/{check_id}/revisions/{digest}/withdraw",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                audit_engagement::withdrawals::withdraw_check,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}/withdraw",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                audit_engagement::withdrawals::withdraw_report,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/retention/overview",
            route_guard::get(Members(READ_RETENTION), evidence_retention::overview),
        )
        .route(
            "/retention/rules/{evidence_class}",
            route_guard::put(Members(PRIVACY), evidence_retention::update_rule)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/retention/preview",
            route_guard::get(Members(READ_RETENTION), evidence_retention::preview),
        )
        .route(
            "/retention/records/{evidence_class}/{record_id}/status",
            route_guard::get(Members(READ_RETENTION), evidence_retention::record_status),
        )
        .route(
            "/retention/run",
            route_guard::post(Members(PRIVACY), evidence_retention::run_manual)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/retention/tombstones",
            route_guard::get(Members(READ_RETENTION), evidence_retention::list_tombstones),
        )
        .route(
            "/retention/legal-holds",
            route_guard::get(Members(READ_RETENTION), evidence_retention::list_holds)
                .post(Members(LEGAL_HOLD), evidence_retention::place_hold)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/retention/legal-holds/{id}/release",
            route_guard::post(Members(LEGAL_HOLD), evidence_retention::release_hold)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/documents/{id}/versions/{version}/redactions",
            route_guard::get(
                Members(OWN_CONTROLS),
                evidence_retention::redactions::list_document_redactions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                evidence_retention::redactions::create_document_file_redaction,
            ),
        )
        .route(
            "/documents/{id}/versions/{version}/redactions/text",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                evidence_retention::redactions::create_document_text_redaction,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/documents/{id}/versions/{version}/redactions/{redaction_id}/download",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_retention::redactions::download_document_redaction,
            ),
        )
        .route(
            "/checks/{id}/revisions/{digest}/redactions",
            route_guard::get(
                Members(OWN_CONTROLS),
                evidence_retention::redactions::list_check_redactions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                evidence_retention::redactions::create_check_redaction,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/controls",
            route_guard::get(Members(OWN_CONTROLS), control_register::list)
                .post(Members(MANAGE_PROGRAM), control_register::create)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/check-summaries",
            route_guard::get(
                MembersOrPublicDemo(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer, Role::Tester])),
                list_check_summaries,
            ),
        )
        .route(
            "/checks/{id}",
            route_guard::get(
                MembersOrPublicDemo(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer, Role::Tester])),
                check_detail,
            ),
        )
        .route(
            "/authentication",
            route_guard::get(
                Public("the sign-in page lists the sign-in methods before a session exists"),
                oidc_routes::options,
            ),
        )
        .route(
            "/oidc/start",
            route_guard::post(
                Public("starts single sign-on before a session exists"),
                oidc_routes::start,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/oidc/callback",
            route_guard::get(
                Public("the identity provider returns the browser here to finish sign-in"),
                oidc_routes::callback,
            ),
        )
        .route(
            "/checks/{id}/export",
            route_guard::post(
                Members(OWN_CONTROLS.or(&[Role::Reviewer, Role::Tester])),
                export_check,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/checks/{id}/bundle",
            route_guard::post(
                Members(OWN_CONTROLS.or(&[Role::Reviewer, Role::Tester])),
                export_bundle,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/checks/{id}/connector-record",
            route_guard::post(
                Members(OWN_CONTROLS.or(&[Role::Reviewer, Role::Tester])),
                connector_record::export,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/session",
            route_guard::get(
                Public("answers whether the browser has a session, and why it ended"),
                access::current_session,
            )
            .post(Public("signs in with an access code"), access::sign_in)
            .delete(
                Public("signs out, also when the session has already ended"),
                access::sign_out,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/test-catalog",
            route_guard::get(Members(READ_TESTS), test_catalog_routes::list),
        )
        .route(
            "/test-catalog/custom-rules",
            route_guard::get(
                Members(READ_TESTS),
                open_compliance_views::custom_rule_view::catalog,
            ),
        )
        .route(
            "/test-catalog/{ruleId}",
            route_guard::get(Members(READ_TESTS), test_catalog_routes::read),
        )
        .route(
            "/test-catalog/{ruleId}/settings/{parameter}",
            route_guard::put(Members(SET_TEST_SETTINGS), test_settings_routes::change).layer(
                DefaultBodyLimit::max(open_compliance_connectors::test_settings::BODY_LIMIT),
            ),
        )
        .route(
            "/connector-coverage",
            route_guard::get(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                connector_coverage::routes::read,
            ),
        )
        .route(
            "/framework-packs",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::packs::list),
        )
        .route(
            "/email-domains",
            route_guard::get(Members(ADMINISTER), email_domain::routes::list)
                .post_collecting(Members(ADMINISTER), email_domain::routes::add_domain)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/email-domains/schedule",
            route_guard::put(Members(ADMINISTER), email_domain::routes::set_schedule)
                .delete(Members(ADMINISTER), email_domain::routes::clear_schedule)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/email-domains/run",
            route_guard::post_collecting(Members(ADMINISTER), email_domain::routes::run_now)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/email-domains/{name}",
            route_guard::delete(Members(ADMINISTER), email_domain::routes::remove_domain),
        )
        .route(
            "/framework-packs/imports/preview",
            route_guard::post(Members(MANAGE_PROGRAM), framework_packs::packs::preview),
        )
        .route(
            "/framework-packs/imports",
            route_guard::post(Members(MANAGE_PROGRAM), framework_packs::packs::import),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/activation",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                framework_packs::packs::set_activation,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/requirements",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::gaps::requirements),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/requirements/{identifier}/control-tests",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::control_tests::read),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/readiness",
            route_guard::get(Members(MANAGE_PROGRAM), framework_packs::readiness::read),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/mappings",
            route_guard::post(Members(MANAGE_PROGRAM), framework_packs::gaps::map)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/framework-packs/controls/{id}/requirements",
            route_guard::get(Members(OWN_CONTROLS), framework_packs::gaps::for_control),
        )
        .route(
            "/checks/{id}/drafts",
            route_guard::get(Members(MANAGE_PROGRAM), check_drafts::read)
                .post_collecting(Members(MANAGE_PROGRAM), check_drafts::generate)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/checks/{id}/drafts/{draft_id}/decisions",
            route_guard::post(Members(MANAGE_PROGRAM), check_drafts::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/my-work",
            route_guard::get(Members(ANY_MEMBER), my_work::list),
        )
        .route(
            "/my-work/{group}",
            route_guard::get(Members(ANY_MEMBER), my_work::list_group),
        )
        .route(
            "/my-work/bulk/assign-owner",
            route_guard::post(Members(MANAGE_PROGRAM), my_work::bulk::bulk_assign_owner)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/my-work/bulk/due-date",
            route_guard::post(Members(MANAGE_PROGRAM), my_work::bulk::bulk_move_due_date)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/notifications",
            route_guard::get(Members(ADMINISTER), notifications::routes::list),
        )
        .route(
            "/notifications/test",
            route_guard::post_collecting(Members(ADMINISTER), notifications::routes::send_test)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .merge(approval_example::switch::routes(access))
        .route(
            "/starter-controls",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::starter_controls::adoption::list,
            ),
        )
        .route(
            "/starter-controls/adoptions",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::starter_controls::adoption::adopt,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/starter-controls/imports",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::starter_controls::import::import,
            )
            .layer(DefaultBodyLimit::disable())
            .layer(axum::middleware::from_fn(
                control_register::starter_controls::import::limit_body,
            )),
        )
        .route(
            "/starter-controls/controls/{id}/library-update",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::starter_controls::updates::read,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::starter_controls::updates::apply_update,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors",
            route_guard::get(Members(READ_VENDORS), vendors::list)
                .post(Members(MANAGE_PROGRAM), vendors::create)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/catalog",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::catalog::list),
        )
        .route(
            "/vendors/{id}",
            route_guard::get(Members(READ_VENDORS), vendors::detail),
        )
        .route(
            "/vendors/{id}/revisions",
            route_guard::get(Members(READ_VENDORS), vendors::revisions)
                .post(Members(MANAGE_PROGRAM), vendors::edit)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/tier",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::answer_tier)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/approval",
            route_guard::post(Members(APPROVE), vendors::approve)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/use",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::start_use)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/offboarding",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::offboard)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/reviews",
            route_guard::post(Members(MANAGE_PROGRAM), vendors::reviews::record)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/review-questions",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::questions::for_vendor),
        )
        .route(
            "/program/risks/{id}/vendor-findings",
            route_guard::get(Members(MANAGE_PROGRAM), vendors::reviews::for_risk),
        )
        .route(
            "/audit-engagements/{id}/exports",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::handoff_history::list,
            ),
        )
        .route(
            "/handoff-signing-keys",
            route_guard::get(Members(ADMINISTER), handoff_package::routes::list),
        )
        .route(
            "/handoff-signing-keys/rotate",
            route_guard::post(Members(ADMINISTER), handoff_package::routes::rotate)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/migrations",
            route_guard::get(Members(MANAGE_PROGRAM), platform_migration::routes::list)
                .post(Members(MANAGE_PROGRAM), platform_migration::routes::run)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/migrations/uploads",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                platform_migration::routes::create_upload,
            ),
        )
        .route(
            "/migrations/uploads/{uploadId}/chunks",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                platform_migration::routes::append_upload_chunk,
            )
            .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/migrations/uploads/{uploadId}",
            route_guard::delete(
                Members(MANAGE_PROGRAM),
                platform_migration::routes::delete_upload,
            ),
        )
        .route(
            "/migrations/preview",
            route_guard::post(Members(MANAGE_PROGRAM), platform_migration::routes::preview)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/migrations/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), platform_migration::routes::detail),
        )
        .route(
            "/vulnerabilities",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                vulnerabilities::list,
            )
            .post(Members(MANAGE_PROGRAM), vulnerabilities::create)
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/policy",
            route_guard::get(Members(MANAGE_PROGRAM), vulnerabilities::policy::read)
                .post(Members(MANAGE_PROGRAM), vulnerabilities::policy::update)
                .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/import/preview",
            route_guard::post(Members(MANAGE_PROGRAM), vulnerabilities::import::preview)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/vulnerabilities/import/apply",
            route_guard::post(Members(MANAGE_PROGRAM), vulnerabilities::import::apply)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/vulnerabilities/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                vulnerabilities::detail,
            )
            .post(Members(MANAGE_PROGRAM), vulnerabilities::update)
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/history",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                vulnerabilities::history,
            ),
        )
        .route(
            "/vulnerabilities/{id}/fix",
            route_guard::post(Members(MANAGE_PROGRAM), vulnerabilities::closure::fix)
                .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/reopen",
            route_guard::post(Members(MANAGE_PROGRAM), vulnerabilities::closure::reopen)
                .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/acceptances",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::propose_acceptance,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/acceptances/{acceptance_id}/decision",
            route_guard::post(
                Members(APPROVE),
                vulnerabilities::closure::decide_acceptance,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/false-positive",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::propose_false_positive,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/false-positive/{proposal_id}/decision",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::decide_false_positive,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/reviewer-selections",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::select_for_reviewer,
            )
            .layer(DefaultBodyLimit::max(vulnerabilities::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/reviewer-selections/{engagement_id}",
            route_guard::delete(
                Members(MANAGE_PROGRAM),
                vulnerabilities::closure::unselect_for_reviewer,
            ),
        )
        .route(
            "/audit-engagements/{id}/feedback/{feedback_id}/nonconformity",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                audit_engagement::governance_records::raise_nonconformity,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/governance/cadence",
            route_guard::get(Members(MANAGE_PROGRAM), governance::cadence::read),
        )
        .route(
            "/governance/cadence",
            route_guard::put(Members(MANAGE_PROGRAM), governance::cadence::update)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/internal-audits",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::internal_audits::list,
            )
            .post(Members(MANAGE_PROGRAM), governance::internal_audits::create)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/internal-audits/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::internal_audits::read,
            ),
        )
        .route(
            "/internal-audits/{id}/revisions",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::internal_audits::list_revisions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                governance::internal_audits::append_revision,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/internal-audits/{id}/findings",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::internal_audits::record_finding,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/management-reviews",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::management_reviews::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/management-reviews/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::management_reviews::read,
            ),
        )
        .route(
            "/management-reviews/{id}/revisions",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                governance::management_reviews::list_revisions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::append_revision,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/management-reviews/{id}/complete",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::complete,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/management-reviews/{id}/actions",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::create_action,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/management-reviews/{id}/actions/{action_id}/complete",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::management_reviews::complete_action,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/nonconformities",
            route_guard::get(
                Members(ASSIGNED_WORK.or(&[Role::Reviewer])),
                governance::nonconformities::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                governance::nonconformities::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/nonconformities/{id}",
            route_guard::get(
                Members(ASSIGNED_WORK.or(&[Role::Reviewer])),
                governance::nonconformities::read,
            ),
        )
        .route(
            "/nonconformities/{id}/revisions",
            route_guard::get(
                Members(ASSIGNED_WORK.or(&[Role::Reviewer])),
                governance::nonconformities::list_revisions,
            )
            .post(
                Members(ASSIGNED_WORK),
                governance::nonconformities::append_revision,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/nonconformities/{id}/effectiveness-reviews",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                governance::nonconformities::record_effectiveness_review,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities",
            route_guard::get(Members(MANAGE_PROGRAM), processing_activities::routes::list)
                .post(
                    Members(MANAGE_PROGRAM),
                    processing_activities::routes::create,
                )
                .layer(DefaultBodyLimit::max(
                    processing_activities::ACTIVITY_BODY_LIMIT,
                )),
        )
        .route(
            "/processing-activities/export",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::direct_export,
            ),
        )
        .route(
            "/processing-activities/exports",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::list_exports,
            )
            .post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::create_export,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/exports/{exportId}/download",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::download_export,
            ),
        )
        .route(
            "/processing-activities/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::detail,
            ),
        )
        .route(
            "/processing-activities/{id}/revisions",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::list_revisions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::revise,
            )
            .layer(DefaultBodyLimit::max(
                processing_activities::ACTIVITY_BODY_LIMIT,
            )),
        )
        .route(
            "/processing-activities/{id}/reviews",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::record_review,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/owner",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::change_owner,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/review-interval",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::change_review_interval,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/status",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::change_status,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/dpia/screenings",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::list_dpia_screenings,
            )
            .post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::record_dpia_screening,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/processing-activities/{id}/dpia/records",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::list_dpia_records,
            )
            .post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::record_dpia,
            )
            .layer(DefaultBodyLimit::max(
                processing_activities::DPIA_BODY_LIMIT,
            )),
        )
        .route(
            "/audit-engagements/{id}/processing-activity-exports",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                processing_activities::routes::list_engagement_exports,
            )
            .post(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::select_engagement_export,
            )
            .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/audit-engagements/{id}/processing-activity-exports/{exportId}",
            route_guard::delete(
                Members(MANAGE_PROGRAM),
                processing_activities::routes::remove_engagement_export,
            ),
        )
        .route(
            "/audit-engagements/{id}/processing-activity-exports/{exportId}/download",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                processing_activities::routes::download_engagement_export,
            ),
        )
        .route(
            "/changes",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Participant, Role::Reviewer])),
                change_records::routes::list,
            )
            .post(
                Members(MANAGE_PROGRAM.or(&[Role::Participant])),
                change_records::routes::create,
            )
            .layer(DefaultBodyLimit::max(change_records::BODY_LIMIT)),
        )
        .route(
            "/changes/systems",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Participant])),
                change_records::routes::systems,
            ),
        )
        .route(
            "/changes/settings",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Participant, Role::Reviewer])),
                change_records::routes::read_settings,
            )
            .put(Members(MANAGE_PROGRAM), change_records::routes::update_settings)
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/changes/imports/preview",
            route_guard::post(Members(MANAGE_PROGRAM), change_records::csv_import::preview)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/changes/imports",
            route_guard::post(Members(MANAGE_PROGRAM), change_records::csv_import::commit)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/changes/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Participant, Role::Reviewer])),
                change_records::routes::detail,
            )
            .put(
                Members(MANAGE_PROGRAM.or(&[Role::Participant])),
                change_records::routes::update,
            )
            .layer(DefaultBodyLimit::max(change_records::BODY_LIMIT)),
        )
        .route(
            "/changes/{id}/submit",
            route_guard::post(
                Members(MANAGE_PROGRAM.or(&[Role::Participant])),
                change_records::routes::submit,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/changes/{id}/approve",
            route_guard::post(Members(APPROVE), change_records::routes::approve)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/changes/{id}/reject",
            route_guard::post(Members(APPROVE), change_records::routes::reject)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/changes/{id}/implement",
            route_guard::post(Members(MANAGE_PROGRAM), change_records::routes::implement)
                .layer(DefaultBodyLimit::max(change_records::BODY_LIMIT)),
        )
        .route(
            "/changes/{id}/close",
            route_guard::post(Members(MANAGE_PROGRAM), change_records::routes::close)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/v1/changes",
            route_guard::post(Token(Scope::RecordChanges), change_records::automation::record)
                .layer(DefaultBodyLimit::max(change_records::BODY_LIMIT)),
        )
        .route(
            "/incidents",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::list,
            )
            .post(Members(MANAGE_PROGRAM), incidents::routes::create)
            .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/settings",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::get_settings,
            ),
        )
        .route(
            "/incidents/settings",
            route_guard::put(Members(MANAGE_PROGRAM), incidents::routes::update_settings)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/follow-ups",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                incidents::routes::list_follow_up_items,
            ),
        )
        .route(
            "/incidents/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::detail,
            ),
        )
        .route(
            "/incidents/{id}",
            route_guard::put(Members(MANAGE_PROGRAM), incidents::routes::update)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/state",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::change_state)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/owner",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::change_owner)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/severity",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::change_severity)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/timeline",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::list_timeline,
            )
            .post(Members(MANAGE_PROGRAM), incidents::routes::append_timeline)
            .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/breach",
            route_guard::put(Members(MANAGE_PROGRAM), incidents::routes::upsert_breach)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/close",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::close)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/follow-ups/{follow_up_id}/complete",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                incidents::routes::complete_follow_up,
            )
            .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/engagements",
            route_guard::post(Members(MANAGE_PROGRAM), incidents::routes::pin_engagement)
                .layer(DefaultBodyLimit::max(incidents::BODY_LIMIT)),
        )
        .route(
            "/incidents/{id}/engagements/{engagement_id}",
            route_guard::delete(
                Members(MANAGE_PROGRAM),
                incidents::routes::unpin_engagement,
            ),
        )
        .route(
            "/incidents/{id}/activity",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                incidents::routes::activity,
            ),
        )
        .route(
            "/data-subject-requests",
            route_guard::get(
                Members(READ_DATA_SUBJECT_REQUESTS),
                data_subject_requests::list,
            )
            .post(Members(PRIVACY), data_subject_requests::create)
            .layer(DefaultBodyLimit::max(
                data_subject_requests::CREATE_UPDATE_BODY_LIMIT,
            )),
        )
        .route(
            "/data-subject-requests/settings",
            route_guard::put(Members(PRIVACY), data_subject_requests::update_settings)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/retention/run",
            route_guard::post(Members(PRIVACY), data_subject_requests::run_retention)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/export",
            route_guard::post(
                Members(READ_DATA_SUBJECT_REQUESTS),
                data_subject_requests::export,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}",
            route_guard::get(
                Members(READ_DATA_SUBJECT_REQUESTS),
                data_subject_requests::detail,
            )
            .put(Members(PRIVACY), data_subject_requests::update)
            .layer(DefaultBodyLimit::max(
                data_subject_requests::CREATE_UPDATE_BODY_LIMIT,
            )),
        )
        .route(
            "/data-subject-requests/{id}/events",
            route_guard::get(
                Members(READ_DATA_SUBJECT_REQUESTS),
                data_subject_requests::list_events,
            ),
        )
        .route(
            "/data-subject-requests/{id}/requester",
            route_guard::get(Members(PRIVACY), data_subject_requests::requester),
        )
        .route(
            "/data-subject-requests/{id}/owner",
            route_guard::post(Members(PRIVACY), data_subject_requests::change_owner)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/identity",
            route_guard::post(Members(PRIVACY), data_subject_requests::update_identity)
                .layer(DefaultBodyLimit::max(data_subject_requests::BODY_LIMIT)),
        )
        .route(
            "/data-subject-requests/{id}/pause",
            route_guard::post(Members(PRIVACY), data_subject_requests::pause_clock)
                .layer(DefaultBodyLimit::max(data_subject_requests::BODY_LIMIT)),
        )
        .route(
            "/data-subject-requests/{id}/resume",
            route_guard::post(Members(PRIVACY), data_subject_requests::resume_clock)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/extension",
            route_guard::post(Members(PRIVACY), data_subject_requests::extend_deadline)
                .layer(DefaultBodyLimit::max(data_subject_requests::BODY_LIMIT)),
        )
        .route(
            "/data-subject-requests/{id}/workflow",
            route_guard::post(Members(PRIVACY), data_subject_requests::update_workflow)
                .layer(DefaultBodyLimit::max(
                    data_subject_requests::WORKFLOW_BODY_LIMIT,
                )),
        )
        .route(
            "/data-subject-requests/{id}/accept",
            route_guard::post(Members(PRIVACY), data_subject_requests::accept)
                .layer(DefaultBodyLimit::max(
                    data_subject_requests::ACCEPT_BODY_LIMIT,
                )),
        )
        .route(
            "/data-subject-requests/{id}/systems/{scopeEntryId}/owner",
            route_guard::post(
                Members(PRIVACY),
                data_subject_requests::reassign_system_task_owner,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/response",
            route_guard::post(Members(PRIVACY), data_subject_requests::record_response)
                .layer(DefaultBodyLimit::max(
                    data_subject_requests::RESPONSE_BODY_LIMIT,
                )),
        )
        .route(
            "/data-subject-requests/{id}/anonymise",
            route_guard::post(Members(PRIVACY), data_subject_requests::anonymise)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/engagements",
            route_guard::post(
                Members(PRIVACY),
                data_subject_requests::select_for_engagement,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/data-subject-requests/{id}/engagements/{engagementId}",
            route_guard::delete(
                Members(PRIVACY),
                data_subject_requests::remove_from_engagement,
            ),
        )
        .route(
            "/data-subject-requests/{id}/erasure/execute",
            route_guard::post(Members(PRIVACY), data_subject_requests::execute_erasure)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_3M)),
        )
        .route(
            "/trust-center",
            route_guard::get(Members(MANAGE_PROGRAM), trust_center::overview),
        )
        .route(
            "/trust-center/settings",
            route_guard::put(Members(MANAGE_PROGRAM), trust_center::update_settings)
                .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/trust-center/documents",
            route_guard::post(Members(MANAGE_PROGRAM), trust_center::publish_document)
                .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/trust-center/documents/{id}/withdraw",
            route_guard::post(Members(MANAGE_PROGRAM), trust_center::withdraw_document)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/public/trust-center/{slug}",
            route_guard::get(
                Public(
                    "serves published Trust Center documents and, when enabled, the read-only subprocessor list to anonymous visitors",
                ),
                trust_center::public_view,
            ),
        )
        .route(
            "/public/trust-center/{slug}/documents/{id}/download",
            route_guard::get(
                Public(
                    "serves a published Trust Center document attachment to anonymous visitors while published",
                ),
                trust_center::public_download,
            ),
        )
        .route(
            "/prowler-imports/settings",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::get_settings,
            )
            .put(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                prowler_imports::routes::update_settings,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/prowler-imports/catalog",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::list_catalog,
            ),
        )
        .route(
            "/prowler-imports",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::list_imports,
            )
            .post(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                prowler_imports::routes::import_scan,
            )
            .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/prowler-imports/{id}",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::read_import,
            ),
        )
        .route(
            "/prowler-imports/{id}/findings",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::list_findings,
            ),
        )
        .route(
            "/prowler-imports/{id}/findings/{finding_id}/verification",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::get_finding_verification,
            ),
        )
        .route(
            "/prowler-imports/{id}/source",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::download_source,
            ),
        )
        .route(
            "/prowler-imports/{id}/framework-suggestions",
            route_guard::get(
                Members(READ_PROWLER_IMPORTS),
                prowler_imports::routes::list_framework_suggestions,
            ),
        )
        .route(
            "/prowler-imports/{id}/framework-suggestions/{suggestion_id}/decision",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                prowler_imports::routes::decide_framework_suggestion,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/controls/{id}/prowler-findings",
            route_guard::get(
                Members(OWN_CONTROLS),
                prowler_imports::routes::list_control_findings,
            ),
        )
        .route(
            "/iso-27001/readiness",
            route_guard::get(Members(MANAGE_PROGRAM), iso27001_isms::read),
        )
        .route(
            "/iso-27001/soa-versions",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::iso27001_soa::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::iso27001_soa::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/iso-27001/soa-versions/seed-from-adopted",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::iso27001_soa::seed_from_adopted,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/iso-27001/soa-versions/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::iso27001_soa::detail,
            )
            .put(
                Members(MANAGE_PROGRAM),
                control_register::iso27001_soa::update,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_3M)),
        )
        .route(
            "/iso-27001/soa-versions/{id}/approve",
            route_guard::post(
                Members(APPROVE),
                control_register::iso27001_soa::approve,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/iso-27001/soa-versions/{id}/export",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::iso27001_soa::export::download,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/iso-27001/objectives",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::isms_objectives::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::isms_objectives::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/iso-27001/objectives/{id}",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                control_register::isms_objectives::update,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/risks/method",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::method::read,
            )
            .put(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::method::upsert,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/program/risks/{id}/treatment-items",
            route_guard::get(
                Members(ANY_INTERNAL_MEMBER),
                control_register::program_risks::treatment_items::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::treatment_items::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/risks/{id}/treatment-items/{item_id}",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::treatment_items::update,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/risks/snapshots",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::snapshots::list,
            )
            .post(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::snapshots::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/program/risks/snapshots/{id}",
            route_guard::get(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::snapshots::detail,
            ),
        )
        .route(
            "/program/risks/snapshots/{id}/export",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                control_register::program_risks::snapshots::export_download,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/audit-engagements/{id}/iso-27001-soa",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::iso27001_soa::read,
            )
            .put(
                Members(MANAGE_PROGRAM),
                audit_engagement::iso27001_soa::select,
            )
            .delete(
                Members(MANAGE_PROGRAM),
                audit_engagement::iso27001_soa::remove,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/audit-engagements/{id}/risk-snapshots",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                audit_engagement::risk_snapshots::select,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/audit-engagements/{id}/risk-snapshots/{snapshot_id}",
            route_guard::get(
                Members(MANAGE_PROGRAM.or(&[Role::Reviewer])),
                audit_engagement::risk_snapshots::read,
            )
            .delete(
                Members(MANAGE_PROGRAM),
                audit_engagement::risk_snapshots::remove,
            ),
        )
}

/// The published API contract: every documented route, with the refusals its declared
/// requirement adds.
fn contract() -> io::Result<utoipa::openapi::OpenApi> {
    let mut access = AccessPolicy::new("http://127.0.0.1:3000", false, false)?;
    access.approval_example = true;
    let mut contract = Api::openapi();
    route_guard::document(&mut contract, api_routes(&access).declared());
    limits::document(&mut contract);
    evidence_retention::document_limits(&mut contract);
    Ok(contract)
}

/// Formats an OpenAPI document deterministically, sorting top-level `x-*` extensions in a
/// `serde_json::Map` (`BTreeMap`) so `utoipa`'s `HashMap`-backed `Extensions` never flips key
/// order across runs.
fn format_contract_pretty(mut spec: utoipa::openapi::OpenApi) -> io::Result<String> {
    let extensions = spec
        .extensions
        .take()
        .map(|ext| match serde_json::to_value(ext) {
            Ok(serde_json::Value::Object(map)) => Ok(map),
            Ok(_) => Err(io::Error::other(
                "OpenAPI extensions did not serialize as object",
            )),
            Err(error) => Err(io::Error::other(error)),
        })
        .transpose()?;
    let Some(extensions) = extensions else {
        return Ok(spec.to_pretty_json()?);
    };
    #[derive(serde::Serialize)]
    struct OrderedOpenApi {
        #[serde(flatten)]
        spec: utoipa::openapi::OpenApi,
        #[serde(flatten)]
        extensions: serde_json::Map<String, serde_json::Value>,
    }
    serde_json::to_string_pretty(&OrderedOpenApi { spec, extensions }).map_err(io::Error::other)
}

#[utoipa::path(
    get,
    path = "/api/overview",
    operation_id = "getWorkspaceOverview",
    responses(
        (status = 200, description = "Totals for all authorized checks, up to five recent check summaries, and the nearest open audit engagement milestone", body = Overview),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 500, description = "Overview could not be read", body = ApiError)
    )
)]
async fn workspace_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Overview>, AppError> {
    let (mut tx, member) = begin_checks_read(&state, &headers).await?;
    let mut overview = checks::overview(&mut tx, member.as_ref())
        .await
        .map_err(errors::database_unavailable)?;
    overview.next_audit_milestone = match member.as_ref() {
        Some(member) => audit_engagement::next_milestone(&mut tx, member)
            .await
            .map_err(errors::database_unavailable)?,
        None => None,
    };
    finish_checks_read(tx, member.as_ref(), None).await?;
    overview.access = member;
    Ok(Json(overview))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckSummaryQuery {
    limit: Option<u16>,
    after_checked_at: Option<DateTime<Utc>>,
    after_id: Option<String>,
    search: Option<String>,
    result: Option<String>,
}

#[utoipa::path(
    get, path = "/api/check-summaries", operation_id = "listCheckSummaries",
    params(
        ("limit" = Option<u16>, Query, description = "Page size from 1 to 100. Defaults to 25."),
        ("search" = Option<String>, Query, description = "Text the check title, repository or identifier contains, ignoring case and surrounding whitespace"),
        ("result" = Option<String>, Query, description = "Comma-separated check results to keep: passed, failed, insufficient_evidence, not_applicable. Absent keeps every result."),
        ("afterCheckedAt" = Option<DateTime<Utc>>, Query, description = "Copy checkedAt verbatim from nextCursor. Requires afterId."),
        ("afterId" = Option<String>, Query, description = "Copy id from nextCursor. Requires afterCheckedAt.")
    ),
    responses(
        (status = 200, description = "Authorized check summaries ordered by checkedAt descending and ID ascending. Only the first page of an unfiltered list is recorded as an Evidence viewed activity event", body = CheckSummaries),
        (status = 400, description = "Invalid page size, result or exclusive cursor", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 500, description = "Check summaries could not be read", body = ApiError)
    )
)]
async fn list_check_summaries(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<CheckSummaryQuery>, QueryRejection>,
) -> Result<Json<CheckSummaries>, AppError> {
    let (mut tx, member) = begin_checks_read(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let limit = query.limit.unwrap_or(checks::DEFAULT_PAGE_SIZE);
    if !(1..=checks::MAX_PAGE_SIZE).contains(&limit) {
        return Err(errors::invalid());
    }
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|search| !search.is_empty());
    if search.is_some_and(|search| search.contains('\0')) {
        return Err(errors::invalid());
    }
    let results = query
        .result
        .as_deref()
        .map(|list| {
            list.split(',')
                .map(|result| {
                    serde_json::from_value::<checks::CheckStatus>(serde_json::Value::from(result))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(|_| errors::invalid())?;
    let cursor = match (query.after_checked_at, query.after_id) {
        (None, None) => None,
        (Some(checked_at), Some(id))
            if checked_at.timestamp_subsec_nanos().is_multiple_of(1_000) && !id.contains('\0') =>
        {
            Some(CheckCursor { checked_at, id })
        }
        _ => return Err(errors::invalid()),
    };
    // Later pages, searches and filters are reads inside one visit; only opening the list leaves an event.
    let opens_list = cursor.is_none() && search.is_none() && results.is_none();
    let mut summaries = checks::summaries(
        &mut tx,
        member.as_ref(),
        limit,
        cursor,
        search,
        results.as_deref(),
    )
    .await
    .map_err(errors::database_unavailable)?;
    if opens_list {
        finish_checks_read(tx, member.as_ref(), None).await?;
    } else {
        tx.commit().await.map_err(errors::database_unavailable)?;
    }
    summaries.access = member;
    Ok(Json(summaries))
}

#[utoipa::path(
    get, path = "/api/checks/{id}", operation_id = "getCheckDetail",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    responses(
        (status = 200, description = "Authorized check with its recorded observations", body = CheckDetail),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Check access was withdrawn (`audit_record_withdrawn`) or restricted to redacted derivatives only (`unredacted_export_restricted`) for this reviewer", body = ApiError),
        (status = 404, description = "Check is unavailable in this scope", body = ApiError),
        (status = 500, description = "Check could not be read", body = ApiError)
    )
)]
async fn check_detail(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
) -> Result<Json<CheckDetail>, AppError> {
    let (mut tx, member) = begin_checks_read(&state, &headers).await?;
    if id.contains('\0') {
        return Err(errors::not_found());
    }
    if let Some(ref member) = member {
        tx = checks::reviewer_guard::enforce_reviewer_check_access(tx, member, &id).await?;
    }
    let check = checks::read(&mut tx, member.as_ref(), &id)
        .await
        .map_err(errors::database_unavailable)?
        .pop()
        .ok_or_else(errors::not_found)?;
    let retention_due_at = checks::read_retention_due_at(&mut tx, member.as_ref(), &id)
        .await
        .map_err(errors::database_unavailable)?;
    finish_checks_read(tx, member.as_ref(), Some(&id)).await?;
    Ok(Json(CheckDetail {
        check,
        access: member,
        retention_due_at,
    }))
}

async fn begin_checks_read(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Option<access::Member>), AppError> {
    if state.access.public_demo {
        let tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        return Ok((tx, None));
    }
    let (tx, member) = access::guard(state, headers).await?;
    Ok((tx, Some(member)))
}

async fn finish_checks_read(
    mut tx: Transaction<'_, Postgres>,
    member: Option<&access::Member>,
    check_id: Option<&str>,
) -> Result<(), AppError> {
    if let Some(member) = member {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "evidence_read",
            check_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/export",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    request_body = ExportRequest,
    responses(
        (status = 200, description = "Authorized check with its recorded observations", body = Check),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Check is unavailable in the session scope", body = ApiError),
        (status = 500, description = "Export could not be prepared", body = ApiError)
    )
)]
async fn export_check(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<([(header::HeaderName, HeaderValue); 1], Json<Check>), AppError> {
    let (tx, member, check) = scoped_export(&state, &id, &headers, payload).await?;
    finish_export(tx, &member, &id).await?;
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=evidence.json"),
        )],
        Json(check),
    ))
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/bundle",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    request_body = ExportRequest,
    responses(
        (status = 200, description = "Portable verification archive", body = Vec<u8>, content_type = "application/x-tar"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "A portable bundle is unavailable in the session scope", body = ApiError),
        (status = 500, description = "Bundle could not be prepared", body = ApiError)
    )
)]
async fn export_bundle(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<([(header::HeaderName, HeaderValue); 2], Vec<u8>), AppError> {
    let (mut tx, member, check) = scoped_export(&state, &id, &headers, payload).await?;
    #[derive(sqlx::FromRow)]
    struct BundleInput {
        #[sqlx(flatten)]
        capture: github_store::CaptureLocation,
        window_from: Option<chrono::DateTime<chrono::Utc>>,
        window_until: Option<chrono::DateTime<chrono::Utc>>,
        window_complete: Option<bool>,
    }
    let input: BundleInput = sqlx::query_as(
        "SELECT capture.record, capture.artifact_digest,
                linked.window_from, linked.window_until, linked.window_complete
         FROM github_change_captures capture
         LEFT JOIN LATERAL (
             SELECT window_from, window_until, failure IS NULL AS window_complete
             FROM github_collection_runs
             WHERE workspace_id = capture.workspace_id AND capture.check_id = ANY(check_ids)
             ORDER BY id DESC LIMIT 1
         ) linked ON TRUE
         WHERE capture.workspace_id = $1 AND capture.check_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    let window = match (input.window_from, input.window_until, input.window_complete) {
        (Some(from), Some(until), Some(complete)) => Some(portable_bundle::CollectionWindow {
            from,
            until,
            complete,
        }),
        _ => None,
    };
    let failure = || AppError::internal(ErrorCode::BundleUnavailable);
    let capture = input
        .capture
        .read(state.evidence_store.as_ref())
        .await
        .map_err(|_| failure())?;
    let archive = portable_bundle::build(&check, &member.workspace_id, &capture, window)
        .map_err(|_| failure())?;
    finish_export(tx, &member, &id).await?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-tar"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=evidence-bundle.tar"),
            ),
        ],
        archive,
    ))
}

async fn shutdown() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = interrupt => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = interrupt.await;
}

#[cfg(test)]
mod error_contract_tests;

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn routes_api_fallback_and_static_files_separately() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://dev@127.0.0.1/unused")
            .unwrap();
        let dist = tempfile::tempdir().unwrap();
        std::fs::write(dist.path().join("index.html"), "workspace").unwrap();
        let access = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let app = app(
            AppState {
                pool,
                evidence_store: None,
                access,
                oidc: None,
                github: None,
            },
            dist.path(),
        );

        for (path, status, content_type, body) in [
            ("/", StatusCode::OK, Some("text/html"), "workspace"),
            ("/controls", StatusCode::OK, Some("text/html"), "workspace"),
            (
                "/audit-engagements",
                StatusCode::OK,
                Some("text/html"),
                "workspace",
            ),
            ("/assets/missing.js", StatusCode::NOT_FOUND, None, ""),
            (
                "/api",
                StatusCode::NOT_FOUND,
                Some("application/json"),
                r#"{"error":"not_found"}"#,
            ),
            (
                "/api/missing",
                StatusCode::NOT_FOUND,
                Some("application/json"),
                r#"{"error":"not_found"}"#,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                content_type,
                "{path}"
            );
            if path.starts_with("/api") {
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            }
            assert_eq!(
                to_bytes(response.into_body(), 1024).await.unwrap(),
                body,
                "{path}"
            );
        }
    }
}
