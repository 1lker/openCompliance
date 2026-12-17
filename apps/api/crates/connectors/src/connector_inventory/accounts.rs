//! The account readers available to access reviews. Only return an allowlisted identity
//! projection. A failed or partial read never yields a snapshot, even for example data.
use super::{ConnectedFence, Health, RunCoverage, connected_fence, example, health, store};
use crate::{ReviewIdentity, access, connector_contract::Provider};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

pub const READERS: &[Provider] = &[
    Provider::GoogleWorkspace,
    Provider::Okta,
    Provider::Entra,
    Provider::Github,
    Provider::Aws,
];

pub fn provider(key: &str) -> Option<Provider> {
    READERS.iter().copied().find(|p| p.as_str() == key)
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountSource {
    pub provider: Provider,
    pub health: Health,
    #[schema(required = true)]
    pub coverage: Option<RunCoverage>,
}

pub struct Reader {
    pub source: AccountSource,
    pub fence: Option<DateTime<Utc>>,
    pub example: bool,
}

impl Reader {
    /// Absence of a deployment configuration is different from a configured reader
    /// without a target filter. Only the dedicated example can supply synthetic rows.
    pub async fn open(
        db: &mut PgConnection,
        workspace: &str,
        provider: Provider,
        configured: Option<Vec<String>>,
        approval_example: bool,
    ) -> Result<Option<Self>, sqlx::Error> {
        let example = approval_example && workspace == access::WORKSPACE && configured.is_none();
        if !READERS.contains(&provider) || (!example && configured.is_none()) {
            return Ok(None);
        }
        let ConnectedFence::Connected(fence) = connected_fence(db, workspace, provider).await?
        else {
            return Ok(None);
        };
        let (health, coverage) = if example {
            let item = example::connector(db, workspace, provider).await?;
            (item.health, item.last_run_coverage)
        } else {
            let times =
                store::run_times(db, workspace, provider, &configured.unwrap_or_default()).await?;
            let health =
                Health::from_recorded(health::latest(db, workspace, provider).await?.state);
            (
                health,
                times.last_run_complete.map(|complete| {
                    if complete {
                        RunCoverage::Complete
                    } else {
                        RunCoverage::Incomplete
                    }
                }),
            )
        };
        Ok(Some(Self {
            source: AccountSource {
                provider,
                health,
                coverage,
            },
            fence,
            example,
        }))
    }

    pub fn example_accounts(&self) -> Option<Vec<ReviewIdentity>> {
        if !self.example
            || self.source.coverage != Some(RunCoverage::Complete)
            || self.source.health != Health::Healthy
        {
            return None;
        }
        Some(
            [
                ("alex", "Alex Example"),
                ("sam", "Sam Example"),
                ("ren", "Ren Example"),
            ]
            .into_iter()
            .map(|(login, name)| ReviewIdentity {
                account: format!("{login}@example.com"),
                display_name: Some(name.into()),
                email: Some(format!("{login}@example.com")),
                ..Default::default()
            })
            .collect(),
        )
    }
}
