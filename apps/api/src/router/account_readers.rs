//! Bind the platform's review contract to the same typed configurations installed
//! for the connector routes. No credential, resource or raw receipt reaches the browser.
use axum::{Extension, http::Extensions};
use open_compliance_connectors::{
    ReviewIdentity,
    connector_contract::Provider,
    connector_inventory::accounts::{Inventory, Read, Target},
};
use sqlx::{PgConnection, PgPool};
use std::sync::Arc;

use crate::{
    azure, azure::groups::GroupDirectory, azure_entra_groups::EntraGroupDirectory, google_cloud,
};

struct Configs(Extensions);

pub(crate) fn registry(extensions: &Extensions) -> Box<dyn Inventory> {
    Box::new(Configs(extensions.clone()))
}

impl Inventory for Configs {
    fn target<'a>(
        &'a self,
        db: &'a mut PgConnection,
        workspace: &'a str,
        provider: Provider,
    ) -> Target<'a> {
        Box::pin(async move {
            // The providers each workspace can set up. The platform binds the account the
            // workspace connected, as for every target in the database.
            macro_rules! configured {
                ($name:ident) => {{
                    let config = self.0.get().cloned().map(Extension);
                    crate::$name::routes::configured_for(&config, db, workspace).await?
                }};
            }
            macro_rules! set_up {
                ($name:ident) => {
                    configured!($name).map(|_| String::new())
                };
            }
            Ok(match provider {
                Provider::Cloudflare => {
                    configured!(cloudflare).map(|config| config.target().to_owned())
                }
                Provider::Jumpcloud => set_up!(jumpcloud_connector),
                Provider::MongodbAtlas => set_up!(mongodb_atlas_connector),
                Provider::Render => set_up!(render_connector),
                Provider::GoogleCloud => match self.google_cloud(workspace) {
                    Some(config) => Some(google_cloud::accounts::scope(db, config).await?),
                    None => None,
                },
                Provider::Azure => match self.azure(workspace) {
                    Some(config) => {
                        let groups = self.entra_groups();
                        let groups = groups.as_ref().map(|groups| groups as &dyn GroupDirectory);
                        Some(azure::accounts::scope(db, config, groups).await?)
                    }
                    None => None,
                },
                _ => self.bound_target(workspace, provider),
            })
        })
    }

    fn read<'a>(&'a self, pool: &'a PgPool, workspace: &'a str, provider: Provider) -> Read<'a> {
        Box::pin(self.live(pool, workspace, provider))
    }
}

impl Configs {
    fn google_cloud(&self, workspace: &str) -> Option<&google_cloud::Config> {
        let config = self.0.get::<Arc<google_cloud::Config>>()?;
        (config.workspace == workspace).then_some(config)
    }

    fn azure(&self, workspace: &str) -> Option<&azure::Config> {
        let config = self.0.get::<Arc<azure::Config>>()?;
        (config.workspace == workspace).then_some(config)
    }

    /// The Entra ID connection, through which Azure's groups are opened.
    fn entra_groups(&self) -> Option<EntraGroupDirectory> {
        let config = self.0.get::<Arc<crate::entra::Config>>()?;
        Some(EntraGroupDirectory::new(Arc::clone(config)))
    }

    /// The target of a provider whose settings name one workspace of this server.
    fn bound_target(&self, workspace: &str, provider: Provider) -> Option<String> {
        macro_rules! bound {
            ($name:ident) => {{
                let c = self.0.get::<Arc<crate::$name::Config>>()?;
                if c.workspace() != workspace {
                    return None;
                }
                c
            }};
        }
        macro_rules! installed {
            ($name:ident) => {{
                bound!($name);
                String::new()
            }};
        }
        // For a database-managed target the platform binds the current connection
        // under the workspace key. An empty filter never selects another workspace.
        Some(match provider {
            Provider::Supabase => bound!(supabase).target().to_owned(),
            Provider::Vercel => bound!(vercel).target().to_owned(),
            Provider::Netlify => bound!(netlify).target().to_owned(),
            Provider::Sentry => bound!(sentry).target().to_owned(),
            Provider::Notion => bound!(notion).target().to_owned(),
            Provider::Zendesk => bound!(zendesk).target().to_owned(),
            Provider::Anthropic => bound!(anthropic).target().to_owned(),
            Provider::Doppler => bound!(doppler).target().to_owned(),
            Provider::Knowbe4 => bound!(knowbe4).base_url().to_owned(),
            Provider::Onepassword => bound!(onepassword).account_id().to_owned(),
            Provider::Snowflake => bound!(snowflake).account().to_owned(),
            Provider::Pagerduty => bound!(pagerduty_connector).target_id(),
            Provider::Slack => bound!(slack_connector).team_id().to_owned(),
            Provider::Bitbucket => installed!(bitbucket),
            Provider::Gitlab => installed!(gitlab),
            Provider::AzureDevops => installed!(azure_devops),
            _ => return None,
        })
    }

    async fn live(
        &self,
        pool: &PgPool,
        workspace: &str,
        provider: Provider,
    ) -> Result<Option<Vec<ReviewIdentity>>, sqlx::Error> {
        macro_rules! accounts {
            ($config:ty, $read:path) => {
                match self.0.get::<Arc<$config>>() {
                    Some(config) => $read(config, pool).await,
                    None => Ok(None),
                }
            };
        }
        match provider {
            Provider::GoogleCloud => {
                return match self.google_cloud(workspace) {
                    Some(config) => google_cloud::accounts::review_accounts(config, pool).await,
                    None => Ok(None),
                };
            }
            Provider::Azure => {
                let groups = self.entra_groups();
                let groups = groups.as_ref().map(|groups| groups as &dyn GroupDirectory);
                return match self.azure(workspace) {
                    Some(config) => azure::accounts::review_accounts(config, pool, groups).await,
                    None => Ok(None),
                };
            }
            _ => {}
        }
        if self.bound_target(workspace, provider).is_none() {
            return Ok(None);
        }
        match provider {
            Provider::Slack => accounts!(
                crate::slack_connector::Config,
                crate::slack_connector::schedule::review_accounts
            ),
            Provider::Gitlab => {
                accounts!(crate::gitlab::Config, crate::gitlab::store::review_accounts)
            }
            Provider::AzureDevops => accounts!(
                crate::azure_devops::Config,
                crate::azure_devops::review_accounts
            ),
            _ => Ok(None),
        }
    }
}
