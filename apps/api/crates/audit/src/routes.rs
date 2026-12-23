//! HTTP route registrations for access reviews, audit engagements, governance, privacy, retention, and trust.

mod access_reviews;
mod engagements;
mod governance;
mod privacy;
mod retention_and_trust;
mod soc2_documents;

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
        .merge(soc2_documents::routes())
}

pub fn workspace_export_routes() -> ApiRoutes {
    use crate::workspace_export_jobs as jobs;
    use open_compliance_core::route_guard::{
        self, ADMINISTER,
        Requirement::{DirectMembers, Platform},
    };
    ApiRoutes::new()
        .route(
            "/workspace-exports",
            route_guard::post(DirectMembers(ADMINISTER), jobs::start),
        )
        .route(
            "/workspace-exports/{job_id}",
            route_guard::get(DirectMembers(ADMINISTER), jobs::status),
        )
        .route(
            "/platform/v1/workspaces/{id}/exports",
            route_guard::post(Platform("export_start"), jobs::platform_start),
        )
        .route(
            "/platform/v1/workspaces/{id}/exports/{job_id}",
            route_guard::get(Platform("export_status"), jobs::platform_status),
        )
}
