//! HTTP route registrations for audit engagements, governance, privacy, retention, and trust.

mod engagements;
mod governance;
mod privacy;
mod retention_and_trust;

use open_compliance_core::route_guard::ApiRoutes;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .merge(engagements::routes())
        .merge(governance::routes())
        .merge(privacy::routes())
        .merge(retention_and_trust::routes())
}
