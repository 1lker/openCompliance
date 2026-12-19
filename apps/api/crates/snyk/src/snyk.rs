//! Snyk connector: a read-only Enterprise Service Account API token reads accessible
//! organizations (`GET /orgs` or `GET /orgs/{org_id}`), targets (`GET /orgs/{org_id}/targets`),
//! projects (`GET /orgs/{org_id}/projects`), and open project issues
//! (`GET /orgs/{org_id}/issues`) from Snyk REST API `2024-10-15`.

pub mod client;
pub mod model;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;
use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::client::{ApiToken, SnykClient};
#[cfg(test)]
pub(crate) use self::model::is_official_origin;
pub use self::model::{
    DisposedVulnerability, ExpectedRepository, Inputs, MonitoredParameters, OrgObservationError,
    Region, SlaParameters, SnykIssue, SnykOrg, SnykParameters, SnykProblem, SnykProject,
    SnykSeverity, SnykTarget, SourceError, VulnerabilityDisposition,
};
pub(crate) use self::model::{
    PERM_VIEW_ORG, PERM_VIEW_PROJECT_HISTORY, PERM_VIEW_PROJECTS, parse_org_id,
};
pub use self::{
    rules::{
        CATALOG, EvaluatedRun, JUDGES, PARAMETER_INPUTS, PARAMETERS, RULES, Receipt, RuleSettings,
    },
    schedule::{deadline, run, run_logged, schedule},
    store::{
        Claim, RunError, RunSummary, claim_due, claim_now, interval_hours, rule_scope_decided,
        store_run,
    },
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CoverageReason,
        health::{HealthChange, HealthState},
    },
    test_settings::Settings,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_SNYK_WORKSPACE";
const REGION: &str = "OPEN_COMPLIANCE_SNYK_REGION";
const API_TOKEN_FILE: &str = "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE";
const ORG_ID: &str = "OPEN_COMPLIANCE_SNYK_ORG_ID";

/// Every Snyk deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, REGION, API_TOKEN_FILE, ORG_ID];

/// The Activity event recorded when an operator triggers a manual Snyk run.
pub const COLLECTED: &str = "snyk_collected";

/// Deployment settings for one workspace's Snyk connection. The Service Account API token is read
/// fresh from its file on each run so rotation needs no restart; neither the file path nor token
/// contents ever print in `Debug`.
pub struct Config {
    workspace: String,
    region: Region,
    org_id: Option<String>,
    token_file: PathBuf,
    snyk: SnykClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("region", &self.region)
            .field("org_id", &self.org_id)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub async fn accepts_replacement(
        &self,
        candidate: &open_compliance_connectors::saved_settings::Candidate<'_>,
        expected: &str,
    ) -> bool {
        let Some(token) = candidate.get(API_TOKEN_FILE).and_then(ApiToken::new) else {
            return false;
        };
        self.account_for(token).await.as_deref() == Some(expected)
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Configured official Snyk regional deployment (`SNYK-US-01`, `SNYK-US-02`, `SNYK-EU-01`,
    /// or `SNYK-AU-01`).
    pub fn region(&self) -> Region {
        self.region
    }

    /// Optional pinned canonical lowercase Snyk organization UUID. When `None`, the connector
    /// discovers all accessible organizations via `GET /orgs`.
    pub fn org_id(&self) -> Option<&str> {
        self.org_id.as_deref()
    }

    /// In discovery mode the exact, completely listed set of organizations is the scope.
    pub async fn verified_account(&self) -> Option<String> {
        let token = open_compliance_connectors::saved_settings::credential(
            crate::connector_contract::Provider::Snyk,
            API_TOKEN_FILE,
            &self.token_file,
            ApiToken::new,
        )
        .await?;
        self.account_for(token).await
    }

    async fn account_for(&self, token: ApiToken) -> Option<String> {
        if let Some(org) = self.org_id() {
            let target = self.snyk.get_org(org, &token, deadline()).await.ok()?;
            return (target.id == org).then_some(target.id);
        }
        let listing = self.snyk.list_orgs(&token, deadline()).await;
        if listing.error.is_some() || listing.items.is_empty() {
            return None;
        }
        let mut ids: Vec<_> = listing.items.into_iter().map(|org| org.id).collect();
        ids.sort();
        ids.dedup();
        Some(ids.join(","))
    }

    /// Stable non-secret scope identifier (`{region}:{org_id}` when pinned, else `{region}`).
    pub fn scope_id(&self) -> String {
        match self.org_id.as_deref() {
            Some(org_id) => format!("{}:{org_id}", self.region.as_str()),
            None => self.region.as_str().to_owned(),
        }
    }

    /// Where the Snyk Service Account API token is read from; the token itself stays in memory
    /// only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Configured read-only Snyk REST API client.
    pub fn client(&self) -> &SnykClient {
        &self.snyk
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when no Snyk setting is present.
    /// Refuses public demo mode, approval example mode, and starting without shared OIDC sign-in.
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
                "the Snyk connector is unavailable in public demo mode",
            ));
        }
        if policy.approval_example {
            return Err(io::Error::other(
                "the Snyk connector is unavailable in approval example mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Snyk connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let region = read(REGION)
            .as_deref()
            .and_then(Region::parse)
            .ok_or_else(|| {
                invalid_setting(
                    REGION,
                    "must be one of SNYK-US-01, SNYK-US-02, SNYK-EU-01, or SNYK-AU-01",
                )
            })?;
        let token_file = read(API_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    API_TOKEN_FILE,
                    "must name the Snyk API token file on the server",
                )
            })?;
        let org_id = match read(ORG_ID) {
            Some(raw) => Some(parse_org_id(&raw).ok_or_else(|| {
                invalid_setting(
                    ORG_ID,
                    "must be a Snyk organization UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)",
                )
            })?),
            None => None,
        };
        let snyk = SnykClient::new(region.api_origin())
            .map_err(|_| io::Error::other("no HTTPS client for Snyk"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            region,
            org_id,
            token_file,
            snyk,
        })))
    }

    /// A connector served from a local loopback synthetic HTTP origin (`http://127.0.0.1:<port>/rest`)
    /// for unit and API tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_origin_for_test(
        workspace: &str,
        region: Region,
        org_id: Option<&str>,
        origin: Url,
        token_file: PathBuf,
    ) -> Arc<Self> {
        let snyk = SnykClient::new_for_test(origin)
            .expect("valid loopback Snyk fixture origin")
            .with_backoff_unit(Duration::from_millis(1));
        Self::with_client_for_test(workspace, region, org_id, token_file, snyk)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_client_for_test(
        workspace: &str,
        region: Region,
        org_id: Option<&str>,
        token_file: PathBuf,
        snyk: SnykClient,
    ) -> Arc<Self> {
        let canonical_org_id =
            org_id.map(|id| parse_org_id(id).expect("valid fixture Snyk org UUID"));
        Arc::new(Self {
            workspace: workspace.to_owned(),
            region,
            org_id: canonical_org_id,
            token_file,
            snyk,
        })
    }
}

/// Who started a Snyk collection run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnykRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a Snyk collection run could not authenticate, locate the pinned organization, or reach Snyk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnykRunFailure)]
pub enum Failure {
    /// The API token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Snyk refused the Service Account API token (HTTP 401), including wrong region or plan.
    TokenRefused,
    /// The configured Snyk organization ID returned HTTP 404.
    OrgNotFound,
    /// Snyk endpoints could not be reached or timed out before returning any organization data.
    Unavailable,
}

impl Failure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
            Self::TokenRefused => "token_refused",
            Self::OrgNotFound => "org_not_found",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What one Snyk collection run observed over HTTP before rule evaluation or persistence.
#[derive(Debug)]
pub struct Observed {
    pub started_at: DateTime<Utc>,
    pub inputs: Inputs,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Complete evaluated Snyk collection run ready for persistence.
#[derive(Debug)]
pub struct Collected {
    pub(crate) started_at: DateTime<Utc>,
    pub monitored_settings: Settings,
    pub sla_settings: Settings,
    pub receipt: Receipt,
    pub(crate) monitored_judged: serde_json::Value,
    pub(crate) sla_judged: serde_json::Value,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn push_unique_permission(missing_permissions: &mut Vec<String>, label: &str) {
    if !missing_permissions.iter().any(|existing| existing == label) {
        missing_permissions.push(label.to_owned());
    }
}

/// Derives connection health from the observed Snyk inputs and top-level connection failure.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused) || inputs.has_error(SourceError::Authentication) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if matches!(
        failure,
        Some(Failure::SecretUnreadable | Failure::OrgNotFound | Failure::Unavailable)
    ) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    match inputs.primary_error() {
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(error.coverage_reason()),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Reads Snyk REST API (`2024-10-15`) for one run with no database transaction held:
/// loads the Service Account API token via `secret_file::read`, discovers accessible organizations
/// (or reads the configured pinned organization), pages targets, projects, and open project issues
/// per organization, and classifies connection failure and health.
pub async fn observe(
    config: &Config,
    expected_repositories: Vec<ExpectedRepository>,
    parameters: SnykParameters,
    deadline: tokio::time::Instant,
) -> Observed {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        region: config.region,
        configured_org_id: config.org_id.clone(),
        observed_at: started_at,
        parameters,
        expected_repositories,
        refused_scms: Vec::new(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: Vec::new(),
        targets: Vec::new(),
        projects: Vec::new(),
        issues: Vec::new(),
        org_errors: Vec::new(),
    };

    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Snyk,
        API_TOKEN_FILE,
        &config.token_file,
        ApiToken::new,
    )
    .await;
    let failure = match token {
        None => {
            inputs.orgs_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            if let Some(org_id) = config.org_id.as_deref() {
                match config.snyk.get_org(org_id, &token, deadline).await {
                    Ok(org) => inputs.orgs.push(org),
                    Err(error) => inputs.orgs_error = Some(error),
                }
            } else {
                let listing = config.snyk.list_orgs(&token, deadline).await;
                inputs.orgs = listing.items;
                inputs.orgs_error = listing.error;
            }

            if inputs.orgs_error == Some(SourceError::PermissionDenied) {
                push_unique_permission(&mut inputs.missing_permissions, PERM_VIEW_ORG);
            }

            let short_circuit = inputs.orgs.is_empty()
                && matches!(
                    inputs.orgs_error,
                    Some(
                        SourceError::Authentication
                            | SourceError::OrgNotFound
                            | SourceError::Unavailable
                    )
                );

            if !short_circuit {
                let org_ids: Vec<String> = inputs.orgs.iter().map(|org| org.id.clone()).collect();
                let mut revoked = false;
                for org_id in org_ids {
                    if revoked {
                        inputs.org_errors.push(OrgObservationError {
                            org_id,
                            targets_error: Some(SourceError::Authentication),
                            projects_error: Some(SourceError::Authentication),
                            issues_error: Some(SourceError::Authentication),
                        });
                        continue;
                    }

                    let targets_listing = config.snyk.list_targets(&org_id, &token, deadline).await;
                    if targets_listing.error == Some(SourceError::PermissionDenied) {
                        push_unique_permission(&mut inputs.missing_permissions, PERM_VIEW_PROJECTS);
                    }
                    inputs.targets.extend(targets_listing.items);
                    revoked = targets_listing.error == Some(SourceError::Authentication);

                    let projects_error = if revoked {
                        Some(SourceError::Authentication)
                    } else {
                        let projects_listing =
                            config.snyk.list_projects(&org_id, &token, deadline).await;
                        if projects_listing.error == Some(SourceError::PermissionDenied) {
                            push_unique_permission(
                                &mut inputs.missing_permissions,
                                PERM_VIEW_PROJECTS,
                            );
                        }
                        inputs.projects.extend(projects_listing.items);
                        revoked = projects_listing.error == Some(SourceError::Authentication);
                        projects_listing.error
                    };

                    let issues_error = if revoked {
                        Some(SourceError::Authentication)
                    } else {
                        let issues_listing =
                            config.snyk.list_issues(&org_id, &token, deadline).await;
                        if issues_listing.error == Some(SourceError::PermissionDenied) {
                            push_unique_permission(
                                &mut inputs.missing_permissions,
                                PERM_VIEW_PROJECT_HISTORY,
                            );
                        }
                        inputs.issues.extend(issues_listing.items);
                        revoked = issues_listing.error == Some(SourceError::Authentication);
                        issues_listing.error
                    };

                    if targets_listing.error.is_some()
                        || projects_error.is_some()
                        || issues_error.is_some()
                    {
                        inputs.org_errors.push(OrgObservationError {
                            org_id,
                            targets_error: targets_listing.error,
                            projects_error,
                            issues_error,
                        });
                    }
                }
            }

            if inputs.has_error(SourceError::Authentication) {
                Some(Failure::TokenRefused)
            } else if inputs.orgs_error == Some(SourceError::OrgNotFound) {
                Some(Failure::OrgNotFound)
            } else if inputs.orgs_error == Some(SourceError::Unavailable) && inputs.orgs.is_empty()
            {
                Some(Failure::Unavailable)
            } else {
                None
            }
        }
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = run_health(&inputs, failure);
    Observed {
        started_at,
        inputs,
        failure,
        health,
    }
}

/// Evaluates an [`Observed`] Snyk HTTP snapshot with in-transaction Open Compliance
/// vulnerability register dispositions and resolved rule settings into a [`Collected`] run in a
/// single pass (reusing the compact judged payloads during persistence).
pub fn finalize_observed(
    mut observed: Observed,
    register_dispositions: Vec<DisposedVulnerability>,
    settings: &RuleSettings,
) -> Collected {
    observed.inputs.register_dispositions = register_dispositions;
    let (receipt, monitored_judged, sla_judged) = EvaluatedRun::new(observed.inputs).into_parts();
    Collected {
        started_at: observed.started_at,
        monitored_settings: settings.monitored.clone(),
        sla_settings: settings.sla.clone(),
        receipt,
        monitored_judged,
        sla_judged,
        failure: observed.failure,
        health: observed.health,
    }
}

/// Collects Snyk REST API (`2024-10-15`) data over HTTP using resolved workspace test settings
/// and active Open Compliance vulnerability dispositions, evaluating both Snyk rules once into an
/// offline-replayable [`Receipt`].
pub async fn collect_with_settings(
    config: &Config,
    expected_repositories: Vec<ExpectedRepository>,
    register_dispositions: Vec<DisposedVulnerability>,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let observed = observe(
        config,
        expected_repositories,
        settings.parameters(),
        deadline,
    )
    .await;
    finalize_observed(observed, register_dispositions, settings)
}

#[cfg(test)]
mod client_tests;
#[cfg(test)]
mod tests;
