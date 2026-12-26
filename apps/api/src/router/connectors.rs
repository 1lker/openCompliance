//! Connector route assembly (Azure, Entra, and Google Cloud routes remain here while their
//! crates are off-limits).

use axum::extract::DefaultBodyLimit;

use crate::azure;
use crate::entra;
use crate::google_cloud;
use crate::limits;
use crate::route_guard::Requirement::{DirectMembers, Members};
use crate::route_guard::{self, ADMINISTER, ApiRoutes};

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .merge(open_compliance_aws::routes())
        .merge(open_compliance_azure_devops::routes())
        .merge(open_compliance_bitbucket::routes())
        .merge(open_compliance_cloudflare::routes())
        .merge(open_compliance_crowdstrike_falcon::routes())
        .merge(open_compliance_datadog::routes())
        .merge(open_compliance_digitalocean::routes())
        .merge(open_compliance_email_domain::routes())
        .merge(open_compliance_websites::routes())
        .merge(open_compliance_github::routes())
        .merge(open_compliance_gitlab::routes())
        .merge(open_compliance_google::routes())
        .merge(open_compliance_hr::routes())
        .merge(open_compliance_intune::routes())
        .merge(open_compliance_jamf_pro::routes())
        .merge(open_compliance_jira::routes())
        .merge(open_compliance_jumpcloud::routes())
        .merge(open_compliance_kandji::routes())
        .merge(open_compliance_fleet::routes())
        .merge(open_compliance_personio::routes())
        .merge(open_compliance_hibob::routes())
        .merge(open_compliance_auth0::routes())
        .merge(open_compliance_tailscale::routes())
        .merge(open_compliance_sentinelone::routes())
        .merge(open_compliance_oci::routes())
        .merge(open_compliance_anthropic::routes())
        .merge(open_compliance_openai::routes())
        .merge(open_compliance_clerk::routes())
        .merge(open_compliance_doppler::routes())
        .merge(open_compliance_hetzner::routes())
        .merge(open_compliance_terraform::routes())
        .merge(open_compliance_kubernetes::routes())
        .merge(open_compliance_sentry::routes())
        .merge(open_compliance_posthog::routes())
        .merge(open_compliance_notion::routes())
        .merge(open_compliance_confluence::routes())
        .merge(open_compliance_zendesk::routes())
        .merge(open_compliance_knowbe4::routes())
        .merge(open_compliance_linear::routes())
        .merge(open_compliance_microsoft_defender_endpoint::routes())
        .merge(open_compliance_mongodb_atlas::routes())
        .merge(open_compliance_netlify::routes())
        .merge(open_compliance_okta::routes())
        .merge(open_compliance_onepassword::routes())
        .merge(open_compliance_pagerduty::routes())
        .merge(open_compliance_qualys_vmdr::routes())
        .merge(open_compliance_render::routes())
        .merge(open_compliance_slack::routes())
        .merge(open_compliance_snowflake::routes())
        .merge(open_compliance_snyk::routes())
        .merge(open_compliance_sophos_central::routes())
        .merge(open_compliance_supabase::routes())
        .merge(open_compliance_tenable_vm::routes())
        .merge(open_compliance_vercel::routes())
        .route(
            "/connectors/google-cloud",
            route_guard::get(Members(ADMINISTER), google_cloud::routes::read),
        )
        .route(
            "/connectors/google-cloud/verify",
            route_guard::post_collecting(DirectMembers(ADMINISTER), google_cloud::routes::verify),
        )
        .route(
            "/connectors/google-cloud/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), google_cloud::routes::run_now),
        )
        .route(
            "/connectors/google-cloud/resources/find",
            route_guard::post_collecting(DirectMembers(ADMINISTER), google_cloud::exclusions::find),
        )
        .route(
            "/connectors/google-cloud/exclusions",
            route_guard::post_collecting(DirectMembers(ADMINISTER), google_cloud::exclusions::add),
        )
        .route(
            "/connectors/google-cloud/exclusions/remove",
            route_guard::post(DirectMembers(ADMINISTER), google_cloud::exclusions::remove),
        )
        .route(
            "/connectors/google-cloud/schedule",
            route_guard::put(
                DirectMembers(ADMINISTER),
                google_cloud::routes::configure_schedule,
            ),
        )
        .route(
            "/connectors/azure",
            route_guard::get(Members(ADMINISTER), azure::routes::read),
        )
        .route(
            "/connectors/azure/verify",
            route_guard::post_collecting(DirectMembers(ADMINISTER), azure::routes::verify),
        )
        .route(
            "/connectors/azure/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), azure::routes::run_now),
        )
        .route(
            "/connectors/azure/subscriptions/find",
            route_guard::post_collecting(DirectMembers(ADMINISTER), azure::subscriptions::find),
        )
        .route(
            "/connectors/azure/subscriptions",
            route_guard::post_collecting(DirectMembers(ADMINISTER), azure::subscriptions::add),
        )
        .route(
            "/connectors/azure/schedule",
            route_guard::put(DirectMembers(ADMINISTER), azure::routes::configure_schedule)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/entra",
            route_guard::get(Members(ADMINISTER), entra::routes::read),
        )
        .route(
            "/connectors/entra/runs",
            route_guard::post_collecting(DirectMembers(ADMINISTER), entra::routes::run_now),
        )
        .route(
            "/connectors/entra/schedule",
            route_guard::put(DirectMembers(ADMINISTER), entra::routes::configure_schedule)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/connectors/entra/roster/{objectId}",
            route_guard::post(DirectMembers(ADMINISTER), entra::routes::decide)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
}
