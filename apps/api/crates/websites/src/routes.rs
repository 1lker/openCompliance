//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::websites;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/websites",
            route_guard::get(Members(ADMINISTER), websites::routes::list)
                .post_collecting(DirectMembers(ADMINISTER), websites::routes::add_website)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/websites/schedule",
            route_guard::put(DirectMembers(ADMINISTER), websites::routes::set_schedule)
                .delete(DirectMembers(ADMINISTER), websites::routes::clear_schedule)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/websites/run",
            route_guard::post_collecting(DirectMembers(ADMINISTER), websites::routes::run_now)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/websites/{name}",
            route_guard::delete(DirectMembers(ADMINISTER), websites::routes::remove_website),
        )
}
