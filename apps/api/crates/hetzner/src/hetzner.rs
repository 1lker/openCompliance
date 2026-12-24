//! Read-only Hetzner Cloud collection: one API token with the Read permission per project, up to
//! [`PROJECTS_MAX`] projects in one connection.
pub mod client;
pub mod constants;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;

use std::{
    collections::BTreeSet,
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use chrono::{DateTime, Utc};
use open_compliance_connectors::saved_settings::{self, Candidate, Change, Current, Source};
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{AuthToken, Hetzner, Project},
    constants::{API_ORIGIN, PROJECT_NAME_MAX},
    rules::{COUNT, Inputs, Parameters, Receipt, SourceError},
};
pub use self::{
    schedule::{deadline, run, run_logged, schedule},
    store::{Claim, RunError, claim_due, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CoverageReason, Provider,
        health::{HealthChange, HealthState},
    },
    test_settings::Settings,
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

/// One project as configured: its name and where its token is read from.
struct ProjectSettings {
    name: String,
    token_setting: &'static str,
    token_file: PathBuf,
}

/// The Hetzner connection settings of this installation. Each token is read from its file when
/// each run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    projects: Vec<ProjectSettings>,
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

/// Why an edit of a running connection is not saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditRefusal {
    /// A project would be left with only a name or only a token, or its name cannot be used.
    Incomplete,
    /// Hetzner did not accept a new token.
    TokenRefused,
}

/// Whether `changes` edit the projects of a connection rather than remove it: the first project
/// is required, so clearing one of its settings is only ever part of removing everything.
pub fn edits_projects(changes: &[(String, Change)]) -> bool {
    !changes.iter().any(|(key, change)| {
        matches!(change, Change::Clear) && (key == PROJECTS[0].0 || key == PROJECTS[0].1)
    })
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

    /// A connection to a local test server with one project.
    #[cfg(feature = "test-support")]
    pub fn fixture(workspace: &str, address: std::net::SocketAddr, token_file: PathBuf) -> Self {
        assert!(address.ip().is_loopback());
        Self {
            workspace: workspace.into(),
            projects: vec![ProjectSettings {
                name: "Example".into(),
                token_setting: PROJECTS[0].1,
                token_file,
            }],
            hetzner: Hetzner::new(Url::parse(&format!("http://{address}")).unwrap()).unwrap(),
        }
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn target(&self) -> &str {
        TARGET
    }

    /// The names of the connected projects, in the order of the form.
    pub fn project_names(&self) -> impl Iterator<Item = &str> {
        self.projects.iter().map(|project| project.name.as_str())
    }

    /// Where the first project's token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.projects
            .first()
            .map(|project| project.token_file.display().to_string())
            .unwrap_or_default()
    }

    /// The file each project's token is read from.
    pub fn token_files(&self) -> impl Iterator<Item = &Path> {
        self.projects
            .iter()
            .map(|project| project.token_file.as_path())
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
            projects.push(ProjectSettings {
                name,
                token_setting,
                token_file,
            });
        }
        let origin = Url::parse(API_ORIGIN).map_err(io::Error::other)?;
        let hetzner =
            Hetzner::new(origin).map_err(|_| io::Error::other("no HTTPS client for Hetzner"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            projects,
            hetzner,
        })))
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
        for ProjectSettings {
            name,
            token_setting,
            token_file,
        } in &self.projects
        {
            let token = saved_settings::credential(
                Provider::Hetzner,
                token_setting,
                token_file,
                AuthToken::parse,
            )
            .await;
            let Some(token) = token else {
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
