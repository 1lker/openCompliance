//! Crate-root re-exports of workspace crate modules and core API types used across the router
//! package and its integration tests.

#[cfg(test)]
pub(crate) use open_compliance_connectors::{collection_catch_up, hr_roster};
#[cfg(test)]
pub(crate) use open_compliance_controls::check_review_store;
pub(crate) use open_compliance_controls::{
    connector_record, people_register, people_source, restore_drills,
};
#[cfg(test)]
pub(crate) use open_compliance_core::capabilities;
pub(crate) use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, evidence_store,
    installation_identity, limits, oidc_provider, route_guard, server_secret, valid_id,
};
pub(crate) use open_compliance_github::{github_inventory, github_store, portable_bundle};
#[cfg(test)]
pub(crate) use open_compliance_github::{github_schedule_store, github_window_store};
pub(crate) use open_compliance_github_client::{github_approval, github_transport};
pub(crate) use open_compliance_google::google_schedule;
pub(crate) use open_compliance_identity::{first_setup, oidc_routes};
pub(crate) use open_compliance_views::{
    check_routes, connector_inventory_routes, connector_settings_routes, feedback,
    isms_suggestions, iso27001_isms, needs_attention, policy_reminders, release_update,
    test_catalog_routes, test_owners, test_selection_routes, test_settings_routes,
};
