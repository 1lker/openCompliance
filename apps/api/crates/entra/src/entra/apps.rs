//! The tenant's enterprise apps, read only to suggest vendors for the vendor register. The
//! permission is optional, so leaving it out changes no check and no health.

use serde_json::Value;
use tokio::time::Instant;

use super::{
    constants::{MICROSOFT_TENANTS, NON_GALLERY_TEMPLATE, SERVICE_PRINCIPALS_URL},
    source::{Fetch, SourceError},
};
use open_compliance_connectors::{
    microsoft_graph::list_all_until,
    vendor_apps::{App, AppsRead, READ_BUDGET},
};

const APPLICATION: &str = "Application";

/// The app when it can be another company's: registered in a tenant that is neither this one nor
/// Microsoft's, or added from the gallery. One added by hand counts as the organisation's own, and
/// a plain registration of this tenant is its own software.
fn suggested(item: &Value, tenant: &str) -> Option<App> {
    let name = item["displayName"].as_str()?;
    if item["servicePrincipalType"].as_str() != Some(APPLICATION)
        || item["accountEnabled"].as_bool() != Some(true)
    {
        return None;
    }
    let owner = item["appOwnerOrganizationId"].as_str()?;
    if MICROSOFT_TENANTS
        .iter()
        .any(|microsoft| microsoft.eq_ignore_ascii_case(owner))
    {
        return None;
    }
    let is_custom = if owner.eq_ignore_ascii_case(tenant) {
        item["applicationTemplateId"]
            .as_str()?
            .eq_ignore_ascii_case(NON_GALLERY_TEMPLATE)
    } else {
        false
    };
    Some(App {
        name: name.to_owned(),
        is_custom,
    })
}

/// Lists the tenant's apps when the optional permission is granted, within its own short budget.
pub(super) async fn read(fetch: &impl Fetch, tenant: &str) -> AppsRead {
    let listing = list_all_until(
        fetch,
        SERVICE_PRINCIPALS_URL.to_owned(),
        Instant::now() + READ_BUDGET,
    )
    .await;
    match listing.gap {
        None => AppsRead::Read(
            listing
                .items
                .iter()
                .filter_map(|item| suggested(item, tenant))
                .collect(),
        ),
        Some(SourceError::Refused) => AppsRead::NotGranted,
        Some(_) => AppsRead::Failed,
    }
}
