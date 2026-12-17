//! HTTP route registrations for access reviews, audit engagements, governance, privacy, retention, and trust.

mod access_reviews;
mod engagements;
mod governance;
mod privacy;
mod retention_and_trust;

use open_compliance_connectors::connector_inventory::accounts::Registry;
use open_compliance_core::route_guard::ApiRoutes;

/// The routes of the public Trust Center site: its anonymous Trust Center routes only.
pub fn trust_center_site_routes() -> ApiRoutes {
    retention_and_trust::public_trust_center()
}

pub fn routes(registry: Registry) -> ApiRoutes {
    ApiRoutes::new()
        .merge(access_reviews::routes(registry))
        .merge(engagements::routes())
        .merge(governance::routes())
        .merge(privacy::routes())
        .merge(retention_and_trust::routes())
}
