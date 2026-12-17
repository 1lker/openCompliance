//! Route registrations for the Qualys VMDR connector module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::qualys_vmdr;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/qualys-vmdr",
            route_guard::get(Members(ADMINISTER), qualys_vmdr::routes::read),
        )
        .route(
            "/connectors/qualys-vmdr/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), qualys_vmdr::routes::run_now),
        )
        .route(
            "/connectors/qualys-vmdr/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                qualys_vmdr::routes::configure_schedule,
            ),
        )
}
