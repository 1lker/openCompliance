//! OpenAPI paths for cross-feature views and check summary/detail/export routes.

#[cfg(test)]
use crate::check_routes::{
    check_detail, export_bundle, export_check, list_check_summaries, workspace_overview,
};
use crate::{
    check_routes::{
        __path_check_detail, __path_export_bundle, __path_export_check,
        __path_list_check_summaries, __path_workspace_overview,
    },
    connector_coverage, connector_inventory_routes, connector_settings_routes, gdpr_readiness,
    iso27001_isms, member_handover, my_work, needs_attention, notifications, policy_reminders,
    setup_checklist, test_catalog_routes, test_settings_routes, workspace_activity,
};

define_openapi! {
    pub(super) struct ViewsApi("views");
    paths(
        workspace_overview,
        list_check_summaries,
        check_detail,
        export_check,
        export_bundle,
        open_compliance_views::api_status::read,
        open_compliance_views::custom_rule_view::catalog,
        open_compliance_views::custom_rule_view::read,
        open_compliance_views::invitation_email::read,
        open_compliance_views::invitation_email::send,
        workspace_activity::list,
        workspace_activity::export,
        policy_reminders::remind_round,
        needs_attention::list,
        setup_checklist::read,
        my_work::list,
        my_work::list_group,
        my_work::bulk::bulk_assign_owner,
        my_work::bulk::bulk_move_due_date,
        open_compliance_views::record_comments::list,
        open_compliance_views::record_comments::open_threads,
        open_compliance_views::record_comments::create,
        open_compliance_views::record_comments::done,
        open_compliance_views::record_comments::resolve,
        open_compliance_views::record_comments::reopen,
        member_handover::owned_work,
        member_handover::handover_owners,
        member_handover::hand_over,
        connector_inventory_routes::list,
        connector_inventory_routes::server_setup,
        connector_settings_routes::read,
        connector_settings_routes::save,
        connector_settings_routes::switch,
        connector_inventory_routes::validate,
        connector_inventory_routes::change_scope,
        connector_inventory_routes::rotate_secret_reference,
        connector_inventory_routes::disconnect,
        connector_inventory_routes::reconnect,
        notifications::routes::list,
        notifications::routes::send_test,
        notifications::routes::get_delivery,
        notifications::routes::retry_delivery,
        notifications::routes::put_settings,
        notifications::preferences::read_mine,
        notifications::preferences::save_mine,
        notifications::preferences::read_workspace_defaults,
        notifications::preferences::save_workspace_defaults,
        notifications::routes::create_destination,
        notifications::routes::update_destination,
        notifications::routes::delete_destination,
        notifications::routes::rotate_destination_secret,
        notifications::routes::send_destination_test,
        test_catalog_routes::list,
        test_catalog_routes::read,
        test_settings_routes::change,
        connector_coverage::routes::read,
        iso27001_isms::read,
        gdpr_readiness::read
    )
}
