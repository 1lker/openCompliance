//! Route registrations for this feature module.

use open_compliance_core::route_guard::Requirement::{DirectMembers, Members};
use open_compliance_core::route_guard::{self, ADMINISTER, ApiRoutes};

use crate::azure_devops;

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/connectors/azure-devops",
            route_guard::get(Members(ADMINISTER), azure_devops::routes::read),
        )
        .route(
            "/connectors/azure-devops/connect",
            route_guard::post_collecting(DirectMembers(ADMINISTER), azure_devops::routes::connect),
        )
        .route(
            "/connectors/azure-devops/disconnect",
            route_guard::post(DirectMembers(ADMINISTER), azure_devops::routes::disconnect),
        )
        .route(
            "/connectors/azure-devops/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), azure_devops::routes::run_now),
        )
        .route(
            "/connectors/azure-devops/schedule",
            route_guard::post(
                DirectMembers(ADMINISTER),
                azure_devops::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/azure-devops/repositories/{repositoryId}",
            route_guard::post(
                DirectMembers(ADMINISTER),
                azure_devops::routes::decide_repository,
            ),
        )
        .route(
            "/connectors/azure-devops/retrospective-approvals",
            route_guard::post(
                DirectMembers(ADMINISTER),
                azure_devops::routes::record_retrospective_approval,
            ),
        )
}
