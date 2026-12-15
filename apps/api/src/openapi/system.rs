//! OpenAPI paths for system, authentication, identity, and shared contract schemas.

use crate::{
    ApiError, ErrorCode, access, api_tokens, approval_example, assignment_members,
    audit_engagement, control_register, evidence_retention, first_setup, incidents,
    installation_identity, limits, members, my_work, oidc_routes, ops_health, ops_metrics,
    setup_check, vendors, workspace_activity, workspace_name,
};

define_openapi! {
    pub(super) struct SystemApi("system");
    paths(
        ops_health::health,
        ops_health::live,
        ops_health::ready,
        ops_metrics::public_endpoint,
        access::current_session,
        approval_example::switch::roster_list,
        approval_example::switch::switch,
        assignment_members::list,
        workspace_name::rename,
        members::routes::list,
        members::routes::add,
        members::routes::reissue_code,
        members::routes::change_role,
        members::routes::deactivate,
        api_tokens::list,
        api_tokens::create,
        api_tokens::revoke,
        access::sign_in,
        access::sign_out,
        oidc_routes::options,
        oidc_routes::start,
        oidc_routes::callback,
        first_setup::read,
        first_setup::create,
        setup_check::read,
        installation_identity::get_identity,
        installation_identity::confirm_identity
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
}
