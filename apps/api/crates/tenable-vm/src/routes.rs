//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::tenable_vm;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/tenable-vm",
            route_guard::get(Members(ADMINISTER), tenable_vm::routes::read),
        )
        .route(
            "/connectors/tenable-vm/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), tenable_vm::routes::run_now),
        )
        .route(
            "/connectors/tenable-vm/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                tenable_vm::routes::configure_schedule,
            ),
        )
}
