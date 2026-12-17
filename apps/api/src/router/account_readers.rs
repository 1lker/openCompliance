//! Bind the platform's review contract to the same typed configurations installed
//! for the connector routes. No credential, resource or raw receipt reaches the browser.
use axum::{extract::FromRequestParts, http::request::Parts};
use open_compliance_connectors::{
    ReviewIdentity, connector_contract::Provider, connector_inventory::accounts::Inventory,
};
use sqlx::PgPool;
use std::sync::Arc;

pub(super) struct Configs(axum::http::Extensions);

impl<S: Send + Sync> FromRequestParts<S> for Configs {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.clone()))
    }
}

impl Inventory for Configs {
    fn target(&self, workspace: &str, provider: Provider) -> Option<String> {
        macro_rules! config {
            ($name:ident) => {
                self.0.get::<Arc<crate::$name::Config>>()?.as_ref()
            };
        }
        macro_rules! bound {
            ($name:ident) => {{
                let c = config!($name);
                if c.workspace() != workspace {
                    return None;
                }
                c
            }};
        }
        // For a database-managed target the platform binds the current connection
        // under the workspace key. An empty filter never selects another workspace.
        Some(match provider {
            Provider::Supabase => bound!(supabase).target().to_owned(),
            Provider::Vercel => bound!(vercel).target().to_owned(),
            Provider::Netlify => bound!(netlify).target().to_owned(),
            Provider::Cloudflare => bound!(cloudflare).target().to_owned(),
            Provider::Knowbe4 => bound!(knowbe4).base_url().to_owned(),
            Provider::Onepassword => bound!(onepassword).account_id().to_owned(),
            Provider::Snowflake => bound!(snowflake).account().to_owned(),
            Provider::Bamboohr => bound!(bamboohr).subdomain().to_owned(),
            Provider::Pagerduty => bound!(pagerduty_connector).target_id(),
            Provider::Slack => bound!(slack_connector).team_id().to_owned(),
            Provider::Rippling => {
                bound!(rippling);
                String::new()
            }
            Provider::Deel => {
                bound!(deel);
                String::new()
            }
            Provider::Heroku => {
                bound!(heroku_connector);
                String::new()
            }
            Provider::Jumpcloud => {
                bound!(jumpcloud_connector);
                String::new()
            }
            Provider::Render => {
                bound!(render_connector);
                String::new()
            }
            Provider::MongodbAtlas => {
                bound!(mongodb_atlas_connector);
                String::new()
            }
            Provider::Bitbucket => {
                bound!(bitbucket);
                String::new()
            }
            Provider::Gitlab => {
                bound!(gitlab);
                String::new()
            }
            Provider::AzureDevops => {
                bound!(azure_devops);
                String::new()
            }
            _ => return None,
        })
    }

    async fn read(
        &self,
        pool: &PgPool,
        workspace: &str,
        provider: Provider,
    ) -> Option<Vec<ReviewIdentity>> {
        self.target(workspace, provider)?;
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
