//! Read-only Hetzner Cloud collection: one API token with the Read permission per project, up to
//! [`PROJECTS_MAX`] projects in one connection.
pub mod client;
pub mod constants;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(feature = "test-support")]
pub mod test_support;

use std::{
    collections::BTreeSet,
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use chrono::{DateTime, Utc};
use open_compliance_connectors::saved_settings::{self, Candidate, Change, Current, Source};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{AuthToken, Hetzner, Project},
    constants::{API_ORIGIN, PROJECT_NAME_MAX},
    rules::{COUNT, Inputs, Parameters, Receipt, SourceError},
};
pub use self::{
    schedule::{deadline, run, run_logged},
    store::{RunError, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CoverageReason, Provider,
        health::{HealthChange, HealthState},
    },
    test_settings::Settings,
    token_account::{self, Claim, TokenAccount, TokenSource},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_HETZNER_WORKSPACE";

/// How many projects one connection reads.
pub const PROJECTS_MAX: usize = 5;

/// The settings of each project: its name and its token file. The first project is required.
const PROJECTS: [(&str, &str); PROJECTS_MAX] = [
    (
        "OPEN_COMPLIANCE_HETZNER_PROJECT",
        "OPEN_COMPLIANCE_HETZNER_TOKEN_FILE",
    ),
    (
        "OPEN_COMPLIANCE_HETZNER_PROJECT_2",
        "OPEN_COMPLIANCE_HETZNER_TOKEN_2_FILE",
    ),
    (
        "OPEN_COMPLIANCE_HETZNER_PROJECT_3",
        "OPEN_COMPLIANCE_HETZNER_TOKEN_3_FILE",
    ),
    (
        "OPEN_COMPLIANCE_HETZNER_PROJECT_4",
        "OPEN_COMPLIANCE_HETZNER_TOKEN_4_FILE",
    ),
    (
        "OPEN_COMPLIANCE_HETZNER_PROJECT_5",
        "OPEN_COMPLIANCE_HETZNER_TOKEN_5_FILE",
    ),
];

/// Every Hetzner deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 1 + 2 * PROJECTS_MAX] = [
    WORKSPACE,
    PROJECTS[0].0,
    PROJECTS[0].1,
    PROJECTS[1].0,
    PROJECTS[1].1,
    PROJECTS[2].0,
    PROJECTS[2].1,
    PROJECTS[3].0,
    PROJECTS[3].1,
    PROJECTS[4].0,
    PROJECTS[4].1,
];

/// What every check and run of the connection is recorded under. One run covers all projects, so
/// adding or removing one keeps the history of the tests in one place.
pub const TARGET: &str = "hetzner-cloud";

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "hetzner_collected";

/// One project as configured: its name and the setting that holds its token.
struct ProjectSettings {
    name: String,
    token_setting: &'static str,
    /// The token's file, for a further project of the installation's settings.
    token_file: Option<PathBuf>,
}

/// The Hetzner Cloud projects that one workspace reads. Each token is read when each run starts, so
/// a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    /// The first project, which every connection has, and the further ones.
    projects: Vec<ProjectSettings>,
    /// The names of the further projects as a workspace saved them, empty where there is none.
    rest: Vec<String>,
    /// Where the first project's token is read from.
    token: TokenSource,
    hetzner: Hetzner,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("projects", &self.projects.len())
            .finish_non_exhaustive()
    }
}

/// A name an administrator can tell the project by: one short line.
fn valid_project_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= PROJECT_NAME_MAX && !name.contains(char::is_control)
}

/// The Hetzner connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Hetzner;

    const PROVIDER: Provider = Provider::Hetzner;
    const ACCOUNT: &'static str = PROJECTS[0].0;
    const TOKEN: &'static str = PROJECTS[0].1;
    const REST: &'static [&'static str] =
        &[PROJECTS[1].0, PROJECTS[2].0, PROJECTS[3].0, PROJECTS[4].0];
    const OPTIONAL: &'static [&'static str] = Self::REST;
    const ORIGIN: &'static str = API_ORIGIN;

    fn client(origin: Url) -> Option<Hetzner> {
        Hetzner::new(origin).ok()
    }

    fn valid_account(name: &str) -> bool {
        valid_project_name(name.trim())
    }

    fn valid_rest(_: &str, name: &str) -> bool {
        valid_project_name(name.trim())
    }

    fn new(workspace: String, name: String, token: TokenSource, hetzner: Hetzner) -> Self {
        Self {
            workspace,
            projects: vec![ProjectSettings {
                name,
                token_setting: Self::TOKEN,
                token_file: None,
            }],
            rest: Vec::new(),
            token,
            hetzner,
        }
    }

    fn with_rest(mut self, rest: Vec<String>) -> Self {
        let further = PROJECTS.into_iter().skip(1).zip(&rest);
        self.projects
            .extend(further.filter(|(_, name)| !name.is_empty()).map(
                |((_, token_setting), name)| ProjectSettings {
                    name: name.clone(),
                    token_setting,
                    token_file: None,
                },
            ));
        self.rest = rest;
        self
    }

    fn rest(&self) -> &[String] {
        &self.rest
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    fn target(&self) -> &str {
        TARGET
    }

    /// The first project's name.
    fn account(&self) -> &str {
        self.project_names().next().unwrap_or_default()
    }

    fn token(&self) -> &TokenSource {
        &self.token
    }

    async fn run_scheduled(
        &self,
        pool: &PgPool,
        claim: &Claim,
        deadline: tokio::time::Instant,
    ) -> bool {
        run_logged(pool, self, claim, deadline, Trigger::Scheduled, None).await
    }
}

/// Whether a workspace can connect with its own settings once `changes` are saved over `fields`:
/// also each further project has both a name and a token, or neither.
pub fn valid_setup(fields: &[Current], changes: &[(String, Change)]) -> bool {
    let set = |key| saved_settings::set_after(fields, changes, key);
    token_account::valid_setup::<Config>(fields, changes)
        && PROJECTS
            .into_iter()
            .skip(1)
            .all(|(name, token)| set(name) == set(token))
}

/// Why an edit of a running connection is not saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditRefusal {
    /// A project would be left with only a name or only a token, or its name cannot be used.
    Incomplete,
    /// Hetzner did not accept a new token.
    TokenRefused,
}

impl Config {
    /// Whether the connection works once `changes` are saved over `saved`: every project keeps a
    /// name and a token, and Hetzner accepts each new token. Records no evidence and changes no
    /// health.
    pub async fn accepts_edit(
        &self,
        saved: &[Current],
        changes: &[(String, Change)],
    ) -> Result<(), EditRefusal> {
        let proposed = Candidate(changes);
        let cleared = |key: &str| {
            changes
                .iter()
                .any(|(name, change)| name == key && matches!(change, Change::Clear))
        };
        let held = |key: &str| {
            saved
                .iter()
                .find(|current| current.field.key == key && !cleared(key))
        };
        let mut tokens = Vec::new();
        for (i, (name_key, token_key)) in PROJECTS.into_iter().enumerate() {
            let name = proposed
                .get(name_key)
                .or_else(|| held(name_key)?.value.as_deref())
                .map(str::trim);
            let token = proposed.get(token_key);
            let has_token =
                token.is_some() || held(token_key).is_some_and(|c| c.source != Source::Unset);
            let complete = match name {
                Some(name) => has_token && valid_project_name(name),
                None => !has_token && i > 0,
            };
            if !complete {
                return Err(EditRefusal::Incomplete);
            }
            if let Some(token) = token {
                tokens.push(AuthToken::parse(token).ok_or(EditRefusal::TokenRefused)?);
            }
        }
        let deadline = deadline();
        for token in &tokens {
            if !self.hetzner.accepts(token, deadline).await {
                return Err(EditRefusal::TokenRefused);
            }
        }
        Ok(())
    }

    /// The names of the connected projects, in the order of the form.
    pub fn project_names(&self) -> impl Iterator<Item = &str> {
        self.projects.iter().map(|project| project.name.as_str())
    }

    /// The file each project's token is read from; none where a workspace saved its tokens itself.
    pub fn token_files(&self) -> impl Iterator<Item = &Path> {
        let further = self.projects.iter();
        self.token_file()
            .into_iter()
            .chain(further.filter_map(|project| project.token_file.as_deref()))
    }

    /// The token of `project` as it stands now, if it can be read.
    async fn project_token(&self, project: &ProjectSettings) -> Option<AuthToken> {
        let key = project.token_setting;
        match &self.token {
            TokenSource::File(first) => {
                let file = project.token_file.as_ref().unwrap_or(first);
                saved_settings::credential(Self::PROVIDER, key, file, AuthToken::parse).await
            }
            TokenSource::Saved { pool, secrets } => secrets
                .read(pool, &self.workspace, Self::PROVIDER, key, AuthToken::parse)
                .await
                .ok()
                .flatten(),
        }
    }

    /// When the workspace's own settings last changed, and how many it has. Hetzner names no
    /// project, so only this tells a run that a token was replaced by another project's while it
    /// read. None for the installation's settings, which change with a reload.
    async fn revision(
        &self,
        connection: &mut PgConnection,
    ) -> Result<Option<(Option<DateTime<Utc>>, i64)>, sqlx::Error> {
        match self.token {
            TokenSource::File(_) => Ok(None),
            TokenSource::Saved { .. } => sqlx::query_as(
                "SELECT max(updated_at), count(*) FROM connector_settings
                  WHERE workspace_id = $1 AND provider = $2",
            )
            .bind(&self.workspace)
            .bind(Self::PROVIDER.as_str())
            .fetch_one(connection)
            .await
            .map(Some),
        }
    }

    /// Reads the settings at startup. `None` when no Hetzner setting is present. Refuses to start
    /// without shared OIDC sign-in or in public demo mode.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, setting)
    }

    pub fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: impl Fn(&str) -> Option<String>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| read(key).is_none()) {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(io::Error::other(
                "the Hetzner connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Hetzner connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let filled = |key: &str| {
            read(key)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let mut projects = Vec::new();
        for (i, (name_key, token_setting)) in PROJECTS.into_iter().enumerate() {
            let (name, token_file) = (filled(name_key), filled(token_setting));
            if i > 0 && name.is_none() && token_file.is_none() {
                continue;
            }
            let name = name
                .filter(|name| valid_project_name(name))
                .ok_or_else(|| {
                    invalid_setting(name_key, "must name the Hetzner Cloud project of the token")
                })?;
            let token_file = token_file.map(PathBuf::from).ok_or_else(|| {
                invalid_setting(
                    token_setting,
                    "must name the file on the server with the project's API token",
                )
            })?;
            projects.push((name, token_setting, token_file));
        }
        let mut projects = projects.into_iter();
        let (name, _, token_file) = projects
            .next()
            .ok_or_else(|| io::Error::other("Hetzner has no project"))?;
        let token = TokenSource::File(token_file);
        let mut config = Self::new(workspace, name, token, Self::production()?);
        config.projects.extend(
            projects.map(|(name, token_setting, token_file)| ProjectSettings {
                name,
                token_setting,
                token_file: Some(token_file),
            }),
        );
        Ok(Some(Arc::new(config)))
    }

    /// Reads every project, one after the other. A project that cannot be read does not stop the
    /// others.
    async fn read_projects(
        &self,
        parameters: &Parameters,
        deadline: tokio::time::Instant,
    ) -> Vec<Project> {
        let mut projects: Vec<Project> = Vec::new();
        let mut tokens: Vec<AuthToken> = Vec::new();
        let mut seen = BTreeSet::new();
        for settings in &self.projects {
            let name = &settings.name;
            let Some(token) = self.project_token(settings).await else {
                projects.push(Project::unread(name, SourceError::SecretUnreadable));
                continue;
            };
            let mut project = if tokens.iter().any(|used| used.same(&token)) {
                Project::unread(name, SourceError::DuplicateProject)
            } else {
                self.hetzner.project(name, &token, deadline).await
            };
            // Another token of the same project: its servers would count twice.
            if project.ids().any(|id| seen.contains(&id)) {
                project = Project::unread(name, SourceError::DuplicateProject);
            }
            seen.extend(project.ids());
            // Labels can say anything about a customer: keep only those the settings name.
            for server in &mut project.servers.items {
                server.labels.retain(|label| parameters.leaves_out(label));
            }
            tokens.push(token);
            projects.push(project);
        }
        projects
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HetznerRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read no project at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HetznerRunFailure)]
pub enum Failure {
    /// No token file could be read, is a regular file of at most 64 KiB, and holds a token.
    SecretUnreadable,
    /// Hetzner refused every token (HTTP 401).
    TokenRefused,
    /// Hetzner could not be reached or timed out for every project.
    Unavailable,
}

impl Failure {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
            Self::TokenRefused => "token_refused",
            Self::Unavailable => "unavailable",
        }
    }

    fn of(inputs: &Inputs) -> Option<Self> {
        match inputs.shared_error()? {
            SourceError::SecretUnreadable => Some(Self::SecretUnreadable),
            SourceError::Authentication => Some(Self::TokenRefused),
            SourceError::Unavailable => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// What one run read, before it is stored.
pub struct Collected {
    pub(crate) started_at: DateTime<Utc>,
    pub settings: [Settings; COUNT],
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Connection health after a run: every token refused revokes the connection; a single project
/// that could not be read whole, for any reason, degrades it.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    let (state, reason) = match (failure, inputs.primary_source_error()) {
        (Some(Failure::TokenRefused), _) => (HealthState::Revoked, None),
        (Some(Failure::SecretUnreadable | Failure::Unavailable), _) => (
            HealthState::Degraded,
            Some(CoverageReason::SourceUnavailable),
        ),
        (None, Some(error)) => (HealthState::Degraded, Some(rules::coverage_reason(error))),
        (None, None) => (HealthState::Verified, None),
    };
    HealthChange { state, reason }
}

/// Reads Hetzner for one run without holding a transaction: loads each token through the active
/// credential source, reads every project and evaluates the tests under the resolved settings.
pub async fn observe(
    config: &Config,
    settings: [Settings; COUNT],
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let parameters = Parameters::from_settings(&settings);
    let projects = config.read_projects(&parameters, deadline).await;
    let inputs = Inputs {
        observed_at: Utc::now().max(started_at),
        parameters,
        projects,
    };
    let failure = Failure::of(&inputs);
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
        settings,
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
}
