//! HTTP route registrations for controls, policies, program governance, evidence, and registers.

mod controls;
mod evidence;
mod policies;
mod program;
mod registers;

use open_compliance_core::route_guard::ApiRoutes;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .merge(controls::routes())
        .merge(policies::routes())
        .merge(program::routes())
        .merge(evidence::routes())
        .merge(registers::routes())
}
