//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_connectors::connector_inventory::accounts::Registry;
use open_compliance_core::api_tokens::Scope;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{DirectMembers, Members, Public, Token};
use open_compliance_core::route_guard::{
    self, ADMINISTER, ADMINISTER_OR_MANAGE_PROGRAM, ANY_MEMBER, APPROVE_AND_MANAGE_PROGRAM,
    ApiRoutes, MANAGE_PROGRAM, MANAGE_SIGN_IN, OWN_CONTROLS, READ_TESTS, SET_TEST_SETTINGS,
    automation, record_writes,
};

use crate::{
    api_status, asset_routes, check_routes, connector_coverage, connector_inventory_routes,
    connector_settings_routes, custom_rule_view, feedback, gdpr_readiness, invitation_email,
    isms_suggestions, iso27001_isms, member_handover, my_work, needs_attention, notifications,
    person_record, policy_reminders, record_comments, release_update, setup_checklist,
    test_catalog_routes, test_owners, test_selection_routes, test_settings, test_settings_routes,
    test_tickets, trends, workspace_activity, workspace_areas,
};

pub fn platform_routes() -> ApiRoutes {
    ApiRoutes::new().route(
        "/platform/v1/workspaces/{id}/usage",
        route_guard::get(
            route_guard::Requirement::Platform("usage"),
            crate::workspace_usage::read,
        ),
    )
}

pub fn routes(registry: Registry) -> ApiRoutes {
    ApiRoutes::new()
        .merge(check_routes::routes())
        .route(
            "/workspace/areas/usage",
            route_guard::get(Members(ADMINISTER), workspace_areas::read),
        )
        .route(
            "/release-update",
            route_guard::get(Members(ADMINISTER), release_update::read),
        )
        .route(
            "/program/people/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), person_record::read)
                .layer(axum::Extension(registry)),
        )
        .route(
            "/feedback",
            route_guard::get(Members(ANY_MEMBER), feedback::read),
        )
        .route(
            "/invitations/email",
            route_guard::get(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                invitation_email::read,
            )
            .post_collecting(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                invitation_email::send,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/inventory",
            route_guard::get(Members(ADMINISTER), connector_inventory_routes::list),
        )
        .route(
            "/connectors/server-setup",
            route_guard::get(
                Members(ADMINISTER),
                connector_inventory_routes::server_setup,
            ),
        )
        .route(
            "/connectors/{provider}/settings",
            route_guard::get(Members(ADMINISTER), connector_settings_routes::read)
                .put(DirectMembers(ADMINISTER), connector_settings_routes::save),
        )
        .route(
            "/connectors/{provider}/switch",
            route_guard::put(DirectMembers(ADMINISTER), connector_settings_routes::switch),
        )
        .route(
            "/connectors/inventory/{provider}/scope",
            route_guard::put(
                DirectMembers(ADMINISTER),
                connector_inventory_routes::change_scope,
            ),
        )
        .route(
            "/connectors/inventory/{provider}/secret-reference",
            route_guard::put_collecting(
                DirectMembers(ADMINISTER),
                connector_inventory_routes::rotate_secret_reference,
            ),
        )
        .route(
            "/connectors/inventory/{provider}/disconnect",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                connector_inventory_routes::disconnect,
            ),
        )
        .route(
            "/connectors/inventory/{provider}/reconnect",
            route_guard::post(DirectMembers(ADMINISTER), connector_inventory_routes::reconnect),
        )
        .route(
            "/program/policies/{id}/distribution/rounds/{round_id}/remind",
            route_guard::post(Members(MANAGE_PROGRAM), policy_reminders::remind_round)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/workspace/readiness/needs-attention",
            route_guard::get(Members(MANAGE_PROGRAM), needs_attention::list),
        )
        .route(
            "/workspace/trends",
            route_guard::get(Members(MANAGE_PROGRAM), trends::read),
        )
        .route(
            "/workspace/trends/pdf",
            route_guard::get(Members(MANAGE_PROGRAM), trends::pdf),
        )
        .route(
            "/assets",
            route_guard::get(Members(ADMINISTER_OR_MANAGE_PROGRAM), asset_routes::list)
                .post(Members(ADMINISTER_OR_MANAGE_PROGRAM), asset_routes::record)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/assets/export",
            route_guard::get(Members(ADMINISTER_OR_MANAGE_PROGRAM), asset_routes::export::export),
        )
        .route(
            "/assets/reassign-owner",
            route_guard::post(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                asset_routes::bulk::reassign_owner,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/assets/assign-scope",
            route_guard::post(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                asset_routes::bulk::assign_scope,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/assets/import/preview",
            route_guard::post(Members(ADMINISTER_OR_MANAGE_PROGRAM), asset_routes::import::preview)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    open_compliance_controls::control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/assets/import/apply",
            route_guard::post(Members(ADMINISTER_OR_MANAGE_PROGRAM), asset_routes::import::apply)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    open_compliance_controls::control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/assets/{id}",
            route_guard::get(Members(ADMINISTER_OR_MANAGE_PROGRAM), asset_routes::read)
                .put(Members(ADMINISTER_OR_MANAGE_PROGRAM), asset_routes::update)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/assets/{id}/retire",
            route_guard::post(Members(ADMINISTER_OR_MANAGE_PROGRAM), asset_routes::retire),
        )
        .route(
            "/assets/{id}/tests",
            route_guard::put(Members(APPROVE_AND_MANAGE_PROGRAM), asset_routes::tests::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/assets/{id}/risks",
            route_guard::get(Members(MANAGE_PROGRAM), asset_routes::risks::of_asset)
                .post(Members(MANAGE_PROGRAM), asset_routes::risks::link_risks)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/risks/{id}/assets",
            route_guard::get(Members(MANAGE_PROGRAM), asset_routes::risks::of_risk)
                .post(Members(MANAGE_PROGRAM), asset_routes::risks::link_assets)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/program/risks/{id}/assets/{asset_id}",
            route_guard::delete(Members(MANAGE_PROGRAM), asset_routes::risks::unlink),
        )
        .route(
            "/workspace/setup-checklist",
            route_guard::get(Members(MANAGE_PROGRAM), setup_checklist::read),
        )
        .route(
            "/v1/controls",
            route_guard::post(Token(Scope::WriteControls), record_writes::create_control)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/controls/{id}",
            route_guard::put(Token(Scope::WriteControls), record_writes::update_control)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/controls/{id}/retire",
            route_guard::post(Token(Scope::WriteControls), record_writes::retire_control)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/v1/risks",
            route_guard::post(Token(Scope::WriteRisks), record_writes::create_risk)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/v1/risks/{id}",
            route_guard::put(Token(Scope::WriteRisks), record_writes::update_risk)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/v1/risks/{id}/close",
            route_guard::post(Token(Scope::WriteRisks), record_writes::close_risk)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/risks/{id}/reopen",
            route_guard::post(Token(Scope::WriteRisks), record_writes::reopen_risk)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/policies",
            route_guard::post(Token(Scope::WritePolicies), record_writes::create_policy)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/v1/policies/{id}",
            route_guard::put(Token(Scope::WritePolicies), record_writes::update_policy)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/v1/policies/{id}/submit",
            route_guard::post(Token(Scope::WritePolicies), record_writes::submit_policy)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/v1/policies/{id}/retire",
            route_guard::post(Token(Scope::WritePolicies), record_writes::retire_policy)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/v1/vendors",
            route_guard::post(Token(Scope::WriteVendors), record_writes::create_vendor)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/v1/vendors/{id}",
            route_guard::put(Token(Scope::WriteVendors), record_writes::update_vendor)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/v1/vendors/{id}/use",
            route_guard::post(Token(Scope::WriteVendors), record_writes::use_vendor)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/vendors/{id}/offboarding",
            route_guard::post(Token(Scope::WriteVendors), record_writes::offboarding_vendor)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/vendors/{id}/reopen",
            route_guard::post(Token(Scope::WriteVendors), record_writes::reopen_vendor)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/tasks",
            route_guard::post(Token(Scope::WriteTasks), record_writes::create_task)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/tasks/{id}",
            route_guard::put(Token(Scope::WriteTasks), record_writes::update_task)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/tasks/{id}/complete",
            route_guard::post(Token(Scope::WriteTasks), record_writes::complete_task)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/v1/webhooks",
            route_guard::get(Token(Scope::ManageWebhooks), notifications::webhooks::list)
                .post(Token(Scope::ManageWebhooks), notifications::webhooks::create),
        )
        .route(
            "/v1/webhooks/{id}",
            route_guard::put(Token(Scope::ManageWebhooks), notifications::webhooks::update)
                .delete(Token(Scope::ManageWebhooks), notifications::webhooks::delete),
        )
        .route(
            "/v1/records",
            route_guard::get(Token(Scope::ReadRecords), automation::records),
        )
        .route(
            "/v1/evidence",
            route_guard::post(Token(Scope::CreateEvidence), automation::evidence)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/v1/connector-runs",
            route_guard::post_collecting(Token(Scope::RunConnectorCheck), automation::run)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/v1/audit-handoffs",
            route_guard::post(Token(Scope::ExportAuditHandoff), automation::handoff)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/v1/status",
            route_guard::get(Token(Scope::ReadStatus), api_status::read),
        )
        .route(
            "/custom-rules/{ruleId}",
            route_guard::get(Members(READ_TESTS), custom_rule_view::read),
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
            "/workspace/activity/records",
            route_guard::get(Members(ADMINISTER), workspace_activity::records::list),
        )
        .route(
            "/test-catalog",
            route_guard::get(Members(READ_TESTS), test_catalog_routes::list),
        )
        .route(
            "/test-catalog/outcomes",
            route_guard::get(Members(READ_TESTS), test_catalog_routes::outcomes),
        )
        .route(
            "/test-catalog/custom-rules",
            route_guard::get(Members(READ_TESTS), custom_rule_view::catalog),
        )
        .route(
            "/test-catalog/{ruleId}",
            route_guard::get(Members(READ_TESTS), test_catalog_routes::read),
        )
        .route(
            "/test-catalog/{ruleId}/settings/{parameter}",
            route_guard::put(Members(SET_TEST_SETTINGS), test_settings_routes::change)
                .layer(DefaultBodyLimit::max(test_settings::BODY_LIMIT)),
        )
        .route(
            "/test-selection",
            route_guard::get(Members(ADMINISTER), test_selection_routes::show)
                .put(DirectMembers(ADMINISTER), test_selection_routes::change)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/test-selection/connectors/{provider}",
            route_guard::put(DirectMembers(ADMINISTER), test_selection_routes::change_connector)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/test-catalog/{ruleId}/owner",
            route_guard::put(Members(MANAGE_PROGRAM), test_owners::change),
        )
        .route(
            "/test-catalog/{ruleId}/ticket",
            route_guard::get(Members(OWN_CONTROLS), test_tickets::read)
                .post_collecting(Members(MANAGE_PROGRAM), test_tickets::open)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/test-catalog/{ruleId}/ticket/draft",
            route_guard::get(Members(MANAGE_PROGRAM), test_tickets::draft),
        )
        .route(
            "/ticket-connection",
            route_guard::get(Members(ADMINISTER), test_tickets::read_connection)
                .put_collecting(DirectMembers(ADMINISTER), test_tickets::save_connection)
                .delete(DirectMembers(ADMINISTER), test_tickets::remove_connection)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/ticket-connection/targets",
            route_guard::post_collecting(DirectMembers(ADMINISTER), test_tickets::list_targets)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/connector-coverage",
            route_guard::get(
                Members(ADMINISTER_OR_MANAGE_PROGRAM),
                connector_coverage::routes::read,
            ),
        )
        .route(
            "/members/{member_id}/owned-work",
            route_guard::get(Members(ADMINISTER), member_handover::owned_work),
        )
        .route(
            "/members/{member_id}/handover-owners",
            route_guard::get(Members(ADMINISTER), member_handover::handover_owners),
        )
        .route(
            "/members/{member_id}/handover",
            route_guard::post(DirectMembers(ADMINISTER), member_handover::hand_over)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/comments",
            route_guard::get(
                Members(record_comments::COMMENT_READERS),
                record_comments::list,
            )
            .post(
                Members(record_comments::COMMENTERS),
                record_comments::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/comments/open-threads",
            route_guard::get(
                Members(record_comments::COMMENT_READERS),
                record_comments::open_threads,
            ),
        )
        .route(
            "/comments/{id}/done",
            route_guard::post(Members(record_comments::COMMENTERS), record_comments::done)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/comments/{id}/edit",
            route_guard::post(Members(record_comments::COMMENTERS), record_comments::edit)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/comments/{id}/delete",
            route_guard::post(Members(record_comments::COMMENTERS), record_comments::delete)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/comments/{id}/files",
            route_guard::post(
                Members(record_comments::COMMENTERS),
                record_comments::attach_file,
            ),
        )
        .route(
            "/comments/{id}/files/{file}",
            route_guard::get(
                Members(record_comments::COMMENT_READERS),
                record_comments::download_file,
            ),
        )
        .route(
            "/comments/{id}/resolve",
            route_guard::post(
                Members(record_comments::COMMENTERS),
                record_comments::resolve,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/comments/{id}/reopen",
            route_guard::post(
                Members(record_comments::COMMENTERS),
                record_comments::reopen,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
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
            route_guard::post_collecting(DirectMembers(ADMINISTER), notifications::routes::send_test)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/notifications/slack-messages",
            route_guard::get(Members(ADMINISTER), notifications::slack_direct::read)
                .put(DirectMembers(ADMINISTER), notifications::slack_direct::save)
                .delete(DirectMembers(ADMINISTER), notifications::slack_direct::remove)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/notifications/slack-messages/test",
            route_guard::post_collecting(DirectMembers(ADMINISTER), notifications::slack_direct::test)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/email-settings",
            route_guard::get(Members(ADMINISTER), notifications::email_settings::read)
                .put(DirectMembers(MANAGE_SIGN_IN), notifications::email_settings::save)
                .delete(DirectMembers(MANAGE_SIGN_IN), notifications::email_settings::remove)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/email-settings/test",
            route_guard::post(DirectMembers(MANAGE_SIGN_IN), notifications::email_settings::test)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/notifications/deliveries/{id}",
            route_guard::get(Members(ADMINISTER), notifications::routes::get_delivery),
        )
        .route(
            "/notifications/deliveries/{id}/retry",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                notifications::routes::retry_delivery,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/me/notifications/preferences",
            route_guard::get(Members(ANY_MEMBER), notifications::preferences::read_mine)
                .put(Members(ANY_MEMBER), notifications::preferences::save_mine)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/me/inbox",
            route_guard::get(Members(ANY_MEMBER), notifications::inbox::list),
        )
        .route(
            "/me/inbox/unread",
            route_guard::get(Members(ANY_MEMBER), notifications::inbox::count_unread),
        )
        .route(
            "/me/inbox/read",
            route_guard::post(Members(ANY_MEMBER), notifications::inbox::mark_read)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/notifications/unsubscribe",
            route_guard::get(
                Public("an email's unsubscribe link shows what it turns off before anyone signs in"),
                notifications::unsubscribe::describe,
            )
            .post(
                Public("an email's one-click unsubscribe link turns that email off; the signed link proves the member"),
                notifications::unsubscribe::confirm,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/notifications/defaults",
            route_guard::get(
                Members(ADMINISTER),
                notifications::preferences::read_workspace_defaults,
            )
            .put(
                DirectMembers(ADMINISTER),
                notifications::preferences::save_workspace_defaults,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/notifications/settings",
            route_guard::put(DirectMembers(ADMINISTER), notifications::routes::put_settings)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/notifications/destinations",
            route_guard::post(
                DirectMembers(ADMINISTER),
                notifications::routes::create_destination,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/notifications/destinations/{id}",
            route_guard::patch(
                DirectMembers(ADMINISTER),
                notifications::routes::update_destination,
            )
            .delete(
                DirectMembers(ADMINISTER),
                notifications::routes::delete_destination,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/notifications/destinations/{id}/rotate-secret",
            route_guard::post(
                DirectMembers(ADMINISTER),
                notifications::routes::rotate_destination_secret,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/notifications/destinations/{id}/test",
            route_guard::post_collecting(
                DirectMembers(ADMINISTER),
                notifications::routes::send_destination_test,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/iso-27001/registers/suggestions",
            route_guard::get(Members(MANAGE_PROGRAM), isms_suggestions::list),
        )
        .route(
            "/iso-27001/registers/suggestions/dismissals",
            route_guard::put(Members(MANAGE_PROGRAM), isms_suggestions::set_dismissed)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/iso-27001/readiness",
            route_guard::get(Members(MANAGE_PROGRAM), iso27001_isms::read),
        )
        .route(
            "/gdpr/readiness",
            route_guard::get(Members(MANAGE_PROGRAM), gdpr_readiness::read),
        )
}
