//! The account readers available to access reviews. Only return an allowlisted identity
//! projection. A failed or partial read never yields a snapshot, even for example data.
use super::{ConnectedFence, Health, RunCoverage, connected_fence, example, health, store};
use crate::{
    ReviewIdentity, access,
    connector_contract::{Provider, schedule::INTERVAL_HOURS},
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

mod receipt;

/// Use the longest allowed schedule interval (168 hours, seven days) so even a
/// weekly connector can supply a review until its next collection is due.
const MAX_AGE: chrono::Duration = chrono::Duration::hours(*INTERVAL_HOURS.end() as i64);

pub fn fresh(at: DateTime<Utc>) -> bool {
    let age = Utc::now().signed_duration_since(at);
    age >= chrono::Duration::zero() && age < MAX_AGE
}

/// The API assembles the enabled provider clients. A target is only returned
/// for a configuration belonging to this workspace, which the database decides
/// for a provider each workspace can set up.
pub trait Inventory: Send + Sync {
    fn target<'a>(
        &'a self,
        db: &'a mut PgConnection,
        workspace: &'a str,
        provider: Provider,
    ) -> Target<'a>;
    fn read<'a>(
        &'a self,
        pool: &'a sqlx::PgPool,
        workspace: &'a str,
        provider: Provider,
    ) -> Read<'a>;
}

pub type Target<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<Option<String>, sqlx::Error>> + Send + 'a>>;
/// `None` when the provider could not be read, an error when our own database could not.
pub type Read<'a> = std::pin::Pin<
    Box<dyn Future<Output = Result<Option<Vec<ReviewIdentity>>, sqlx::Error>> + Send + 'a>,
>;
pub type Registry = fn(&axum::http::Extensions) -> Box<dyn Inventory>;

pub const READERS: &[Provider] = &[
    Provider::GoogleWorkspace,
    Provider::Okta,
    Provider::Entra,
    Provider::Github,
    Provider::Aws,
    Provider::GoogleCloud,
    Provider::Azure,
    Provider::Onepassword,
    Provider::Anthropic,
    Provider::AzureDevops,
    Provider::Bitbucket,
    Provider::Cloudflare,
    Provider::Doppler,
    Provider::Gitlab,
    Provider::Jumpcloud,
    Provider::Knowbe4,
    Provider::MongodbAtlas,
    Provider::Netlify,
    Provider::Notion,
    Provider::Pagerduty,
    Provider::Render,
    Provider::Sentry,
    Provider::Slack,
    Provider::Snowflake,
    Provider::Supabase,
    Provider::Vercel,
    Provider::Zendesk,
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
    /// Latest stored run, including an incomplete attempt. Null for live readers.
    #[schema(required = true)]
    pub collected_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub expires_at: Option<DateTime<Utc>>,
    pub expired: bool,
}

impl AccountSource {
    /// A connected source whose stored rows cannot be read: listed as failing, so nobody takes it
    /// for a system that is not connected.
    pub fn unreadable(provider: Provider) -> Self {
        Self {
            provider,
            health: Health::Failing,
            coverage: Some(RunCoverage::Incomplete),
            collected_at: None,
            expires_at: None,
            expired: false,
        }
    }
}

pub struct Reader {
    pub source: AccountSource,
    fence: Option<DateTime<Utc>>,
    /// When the settings last came to name an account that may be another one. Not every system
    /// names the account behind a key, so what was read before counts no more.
    renewed_at: Option<DateTime<Utc>>,
    binding: Option<Binding>,
    target: Option<String>,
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
        let renewed_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT max(COALESCE(restored_at, removed_at)) FROM connector_settings_removals
             WHERE (workspace_id, provider) = ($1, $2)",
        )
        .bind(workspace)
        .bind(provider.as_str())
        .fetch_one(&mut *db)
        .await?;
        let mut resources = configured.unwrap_or_default();
        let binding = if example {
            None
        } else {
            match binding(db, workspace, provider, false).await? {
                Some(None) => return Ok(None),
                Some(Some(binding)) => {
                    if provider == Provider::Slack && resources.first() != Some(&binding.target) {
                        return Ok(None);
                    }
                    resources = vec![binding.target.clone()];
                    Some(binding)
                }
                None => None,
            }
        };
        let stored = receipt::supported(provider);
        let (health, coverage, collected_at) = if example {
            let runs = example::recorded_runs(db, workspace, &[provider]).await?;
            let item = example::connector(db, workspace, provider, &runs).await?;
            (
                item.health,
                item.last_run_coverage,
                if stored { item.last_attempt_at } else { None },
            )
        } else {
            let health =
                Health::from_recorded(health::latest(db, workspace, provider).await?.state);
            let (complete, at) = if stored {
                let run = receipt::latest(
                    db,
                    workspace,
                    provider,
                    resources.first().map(String::as_str),
                    false,
                )
                .await?;
                let since = fence
                    .max(renewed_at)
                    .max(binding.as_ref().map(|b| b.connected_at));
                (
                    run.as_ref()
                        .map(|r| r.complete && since.is_none_or(|change| r.started_at >= change)),
                    run.map(|r| r.finished_at),
                )
            } else {
                (
                    store::run_times(db, workspace, provider, &resources)
                        .await?
                        .last_run_complete,
                    None,
                )
            };
            (
                health,
                complete.map(|ok| {
                    if ok {
                        RunCoverage::Complete
                    } else {
                        RunCoverage::Incomplete
                    }
                }),
                at,
            )
        };
        // The approval example seeds its lists once. Keep their provenance
        // without presenting a deadline that no collection can renew.
        let expires_at = if !example
            && coverage == Some(RunCoverage::Complete)
            && !receipt::blocked(provider, health)
        {
            collected_at.and_then(|at| at.checked_add_signed(MAX_AGE))
        } else {
            None
        };
        Ok(Some(Self {
            source: AccountSource {
                provider,
                health,
                coverage,
                collected_at,
                expires_at,
                expired: expires_at.is_some_and(|deadline| deadline <= Utc::now()),
            },
            fence,
            renewed_at,
            binding,
            target: resources.into_iter().next(),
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
        // What these systems report about an account; the others state neither a role nor a second factor.
        let (high, usual, states_mfa) = match self.source.provider {
            Provider::Github => (Some("Owner"), Some("Member"), true),
            Provider::GoogleWorkspace => (Some("Super admin"), Some("User"), true),
            Provider::Slack => (Some("Owner"), Some("Member"), true),
            Provider::Entra => (Some("Global Administrator"), Some("Member"), true),
            Provider::Aws => (Some("platform"), Some("developers"), true),
            Provider::GoogleCloud => (Some("roles/owner"), Some("roles/viewer"), false),
            Provider::Azure => (Some("Owner"), Some("Reader"), false),
            _ => (None, None, false),
        };
        // The leaver of the example: blocked where the company's accounts come from, forgotten in two systems.
        let leaver = match self.source.provider {
            Provider::GoogleWorkspace | Provider::Okta | Provider::Entra => Some(true),
            Provider::Aws | Provider::Slack => Some(false),
            _ => None,
        };
        let account = |login: &str, name: &str, role: Option<&str>, mfa: bool| ReviewIdentity {
            account: format!("{login}@example.com"),
            display_name: Some(name.into()),
            email: Some(format!("{login}@example.com")),
            roles: role.map(str::to_owned).into_iter().collect(),
            mfa: states_mfa.then_some(mfa),
            ..Default::default()
        };
        let mut accounts = vec![
            account("mara.lindqvist", "Mara Lindqvist", high, true),
            account("rafael.okonkwo", "Rafael Okonkwo", usual, true),
            account("aiko.tanabe", "Aiko Tanabe", usual, false),
        ];
        accounts.extend(leaver.map(|blocked| ReviewIdentity {
            blocked,
            ..account("tomasz.wierzba", "Tomasz Wierzba", usual, true)
        }));
        Some(accounts)
    }
}

impl Reader {
    /// What tells this connection from an earlier one of the same system: the account it reads,
    /// when it was connected or last changed, and which parts of the account are selected.
    pub fn connection(&self) -> serde_json::Value {
        let connected_at = self.binding.as_ref().map(|b| b.connected_at);
        serde_json::json!([self.scope(), self.target, self.fence, connected_at])
    }

    /// What the connection reads: the account, since when it is known to be that one, and the parts
    /// of it that are selected. A new secret for the same account leaves it as it is, and so does what is
    /// left out of a Google Cloud organization: the accounts known there stay known ([`Self::reads_above`]).
    pub fn scope(&self) -> serde_json::Value {
        let selection = self.binding.as_ref().map(|b| &b.selection);
        let account = self.target.as_deref().map(|target| {
            let is_organization = self.source.provider == Provider::GoogleCloud
                && target.starts_with("organizations/");
            target
                .split_once(',')
                .filter(|_| is_organization)
                .map_or(target, |(organization, _)| organization)
        });
        serde_json::json!([account, self.renewed_at, selection])
    }

    /// Whether the list covers what is above the parts it reads. Google Cloud projects that were connected
    /// one by one do not say who holds a role on their folders or organization, and what an administrator
    /// left out of an organization, which the target names after it, may hold a role of anybody.
    pub fn reads_above(&self) -> bool {
        self.source.provider != Provider::GoogleCloud
            || self
                .target
                .as_ref()
                .is_none_or(|target| target.starts_with("organizations/") && !target.contains(','))
    }

    pub fn recorded(&self) -> bool {
        !self.example && receipt::supported(self.source.provider)
    }

    pub async fn receipt(
        &self,
        db: &mut PgConnection,
        workspace: &str,
    ) -> Result<Option<receipt::Receipt>, sqlx::Error> {
        if self.source.coverage != Some(RunCoverage::Complete)
            || receipt::blocked(self.source.provider, self.source.health)
        {
            return Ok(None);
        }
        let since = self
            .fence
            .max(self.renewed_at)
            .max(self.binding.as_ref().map(|b| b.connected_at));
        let provider = self.source.provider;
        Ok(
            receipt::latest(db, workspace, provider, self.target.as_deref(), true)
                .await?
                .and_then(|run| run.snapshot(provider, since)),
        )
    }

    pub async fn current(
        &self,
        db: &mut PgConnection,
        workspace: &str,
        at: DateTime<Utc>,
    ) -> Result<bool, sqlx::Error> {
        let provider = self.source.provider;
        if !super::connected_since(db, workspace, provider, self.fence).await? {
            return Ok(false);
        }
        if let Some(expected) = &self.binding
            && binding(db, workspace, provider, true)
                .await?
                .flatten()
                .as_ref()
                != Some(expected)
        {
            return Ok(false);
        }
        if self.recorded() {
            return Ok(self
                .receipt(db, workspace)
                .await?
                .is_some_and(|r| r.fetched_at == at));
        }
        Ok(true)
    }
}

#[derive(PartialEq, sqlx::FromRow)]
struct Binding {
    target: String,
    connected_at: DateTime<Utc>,
    selection: Vec<i64>,
}

// None means deployment-managed. Some(None) means no active stored connection.
async fn binding(
    db: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    lock: bool,
) -> Result<Option<Option<Binding>>, sqlx::Error> {
    use Provider::*;
    let column = match provider {
        Slack => "team_id",
        Jumpcloud => "org_id",
        Render | MongodbAtlas => "target_id",
        AzureDevops => "organization",
        Gitlab => "base_url",
        Bitbucket => "bb_workspace",
        _ => return Ok(None),
    };
    let active = if matches!(provider, AzureDevops | Gitlab | Bitbucket) {
        "AND disconnected_at IS NULL"
    } else {
        ""
    };
    let selection = if provider == Gitlab {
        "ARRAY(SELECT project_id FROM gitlab_projects WHERE workspace_id = $1 AND decision = 'selected' ORDER BY project_id)"
    } else {
        "ARRAY[]::bigint[]"
    };
    let lock = if lock { "FOR SHARE" } else { "" };
    let sql = format!(
        "SELECT {column} AS target, connected_at, {selection} AS selection FROM {}_connections WHERE workspace_id = $1 {active} {lock}",
        provider.as_str()
    );
    Ok(Some(
        sqlx::query_as::<_, Binding>(sqlx::AssertSqlSafe(sql))
            .bind(workspace)
            .fetch_optional(db)
            .await?,
    ))
}
