//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::email_domain;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/email-domains",
            route_guard::get(Members(ADMINISTER), email_domain::routes::list)
                .post_collecting(DirectMembers(ADMINISTER), email_domain::routes::add_domain)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/email-domains/schedule",
            route_guard::put(
                DirectMembers(ADMINISTER),
                email_domain::routes::set_schedule,
            )
            .delete(
                DirectMembers(ADMINISTER),
                email_domain::routes::clear_schedule,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/email-domains/run",
            route_guard::post_collecting(DirectMembers(ADMINISTER), email_domain::routes::run_now)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/email-domains/{name}",
            route_guard::put(
                DirectMembers(ADMINISTER),
                email_domain::routes::update_domain,
            )
            .delete(
                DirectMembers(ADMINISTER),
                email_domain::routes::remove_domain,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
}
