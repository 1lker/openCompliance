//! HTTP route registrations for access reviews, audit engagements, governance, privacy, retention, and trust.

mod access_reviews;
mod engagements;
mod governance;
mod privacy;
mod retention_and_trust;

use open_compliance_core::route_guard::ApiRoutes;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .merge(access_reviews::routes())
        .merge(engagements::routes())
        .merge(governance::routes())
        .merge(privacy::routes())
        .merge(retention_and_trust::routes())
}
