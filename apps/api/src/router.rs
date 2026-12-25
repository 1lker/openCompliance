//! Assembled API route table merging system routes and per-feature crate routers.

pub(crate) mod account_readers;
mod connectors;
mod system;

use crate::{access::AccessPolicy, route_guard::ApiRoutes};

pub(crate) fn api_routes(access: &AccessPolicy) -> ApiRoutes {
    ApiRoutes::new()
        .merge(system::routes(access))
        .merge(open_compliance_identity::routes())
        .merge(if access.multi_workspace {
            open_compliance_identity::platform_routes()
                .merge(open_compliance_views::platform_routes())
                .merge(open_compliance_audit::workspace_export_routes())
        } else {
            ApiRoutes::new()
        })
        .merge(if access.signup_enabled() {
            open_compliance_identity::signup_routes()
        } else {
            ApiRoutes::new()
        })
        .merge(open_compliance_controls::routes())
        .merge(open_compliance_remediation::routes())
        .merge(open_compliance_audit::routes(account_readers::registry))
        .merge(open_compliance_views::routes(account_readers::registry))
        .merge(connectors::routes())
        .with_extension(crate::audit_engagement::phases::policy_changes())
}
