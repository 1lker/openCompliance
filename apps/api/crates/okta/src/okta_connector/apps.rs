//! The org's app integrations, read only to suggest vendors for the vendor register. The scope is
//! optional and asked for on its own, so leaving it out changes no check and no health.

use serde::Deserialize;
use tokio::time::Instant;

use super::{
    Config, TokenFailure,
    client::{Okta, PrivateKey, array},
    rules::SourceError,
};
use open_compliance_connectors::vendor_apps::{App, AppsRead, READ_BUDGET};

/// Optional read-only scope for `GET /api/v1/apps`.
/// <https://developer.okta.com/docs/api/openapi/okta-management/management/tags/application/other/listapplications>
pub(crate) const SCOPE: &str = "okta.apps.read";
const ENDPOINT: &str = "/api/v1/apps";
/// Largest page `listApplications` documents.
const PAGE_LIMIT: &str = "200";
const STATUS_ACTIVE: &str = "ACTIVE";
/// App keys of an integration made by hand rather than taken from Okta's catalog.
const CUSTOM_KEYS: [&str; 2] = ["oidc_client", "bookmark"];
const CUSTOM_KEY_PREFIX: &str = "template_";
/// Okta's own consoles and plug-ins, which every org lists.
const OKTA_CONSOLE_KEY: &str = "saasure";
const OKTA_KEY_PREFIX: &str = "okta_";

/// The fields read of each app. Its assignments and users are never asked for.
#[derive(Deserialize)]
struct RawApp {
    name: String,
    label: String,
    status: String,
}

/// Whether the integration was made by hand. Okta names a hand-made SAML app after the org and the
/// app, with a number at the end; a catalog app's key carries none.
fn is_custom(key: &str) -> bool {
    CUSTOM_KEYS.contains(&key)
        || key.starts_with(CUSTOM_KEY_PREFIX)
        || key.rsplit_once('_').is_some_and(|(_, tail)| {
            !tail.is_empty() && tail.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn suggested(raw: RawApp) -> Option<App> {
    let is_okta = raw.name == OKTA_CONSOLE_KEY || raw.name.starts_with(OKTA_KEY_PREFIX);
    (raw.status == STATUS_ACTIVE && !is_okta).then(|| App {
        is_custom: is_custom(&raw.name),
        name: raw.label,
    })
}

impl Okta {
    async fn list_apps(
        &self,
        config: &Config,
        key: &PrivateKey,
        deadline: Instant,
    ) -> Result<Vec<App>, AppsRead> {
        let token = self
            .token_for_scope(key, &config.client_id, config.key_id.as_deref(), SCOPE)
            .await
            .map_err(|failure| match failure {
                TokenFailure::Scope => AppsRead::NotGranted,
                _ => AppsRead::Failed,
            })?;
        let apps: Vec<RawApp> = self
            .list(ENDPOINT, &[("limit", PAGE_LIMIT)], array, &token, deadline)
            .await
            .map_err(|error| match error {
                SourceError::ScopeDenied => AppsRead::NotGranted,
                _ => AppsRead::Failed,
            })?;
        Ok(apps.into_iter().filter_map(suggested).collect())
    }
}

/// Lists the org's active apps when the optional scope is granted, within its own short budget.
pub(super) async fn read(config: &Config, key: &PrivateKey, deadline: Instant) -> AppsRead {
    let deadline = deadline.min(Instant::now() + READ_BUDGET);
    match tokio::time::timeout_at(deadline, config.okta.list_apps(config, key, deadline)).await {
        Ok(Ok(apps)) => AppsRead::Read(apps),
        Ok(Err(stopped)) => stopped,
        Err(_) => AppsRead::Failed,
    }
}
