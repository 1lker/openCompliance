//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::Members;
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::supabase;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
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
}
