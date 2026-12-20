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

struct Configs(Extensions);

pub(super) fn registry(extensions: &Extensions) -> Box<dyn Inventory> {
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
                _ => self.bound_target(workspace, provider),
            })
        })
    }

    fn read<'a>(&'a self, pool: &'a PgPool, workspace: &'a str, provider: Provider) -> Read<'a> {
        Box::pin(self.live(pool, workspace, provider))
    }
}

impl Configs {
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
    ) -> Option<Vec<ReviewIdentity>> {
        self.bound_target(workspace, provider)?;
        match provider {
            Provider::Slack => {
                crate::slack_connector::schedule::review_accounts(
                    self.0.get::<Arc<crate::slack_connector::Config>>()?,
                    pool,
                )
                .await
            }
            Provider::Gitlab => {
                crate::gitlab::store::review_accounts(
                    self.0.get::<Arc<crate::gitlab::Config>>()?,
                    pool,
                )
                .await
            }
            Provider::AzureDevops => {
                crate::azure_devops::review_accounts(
                    self.0.get::<Arc<crate::azure_devops::Config>>()?,
                    pool,
                )
                .await
            }
            _ => None,
        }
    }
}
