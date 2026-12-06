//! Views across features: my work, notifications, workspace activity, connector coverage, the
//! connector inventory routes, needs attention and the test catalogue routes and view. It uses
//! `core`, `connectors`, `github`, `google`, `azure`, `google-cloud`, `aws`, `controls`, `remediation`
//! and `audit`; only the router uses it.

pub mod connector_coverage;
pub mod connector_inventory_routes;
pub mod my_work;
pub mod needs_attention;
pub mod notifications;
pub mod test_catalog_routes;
pub mod test_catalog_view;
pub mod workspace_activity;

use open_compliance_audit::{audit_engagement, vendors};
use open_compliance_aws::aws_connector;
use open_compliance_azure::azure;
use open_compliance_connectors::{checks, connector_contract, connector_inventory};
use open_compliance_controls::{check_review, control_register, framework_packs, test_catalog};
use open_compliance_core::{
    ApiError, ApiFailure, AppState, access, api_error, capabilities, config, oidc_provider,
    page_cursor, people, route_guard,
};
use open_compliance_entra::entra;
use open_compliance_github::{github_inventory, github_repositories, github_routes, github_tests};
use open_compliance_google::google_routes;
use open_compliance_google_cloud::google_cloud;
use open_compliance_hr::rippling;
use open_compliance_okta::okta_connector;
use open_compliance_remediation::remediation_tasks;
