//! Azure DevOps Services connector: operator-configured credentials (`Config` and `TokenSeal`),
//! scheduled and manual collection across all 12 rules (IAN-216, IAN-503), repository scope
//! discovery, per-repository PR checkpointing with open emergency PR carry-forward, and
//! deterministic offline replay.

pub mod auth;
pub(crate) mod client;
pub(crate) mod constants;
pub mod routes;
pub mod rules;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use chrono::{DateTime, Duration, Utc};
use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::time::Instant;
use tracing::{error, info, warn};
use utoipa::ToSchema;

use self::{
    auth::{AuthError, AuthKind, Credentials, SecretMaterial},
    client::{
        AdoClient, AdvSecAlert, AdvSecAlertType, AdvSecEnablement, AuditLogSample, AuditStream,
        CollectionAdminExpansion, Hosts, PolicyConfiguration, Project, PullRequest, Repository,
        SourceError, UserEntitlementsListing,
    },
    constants::{AUDIT_RETENTION_DAYS, SCOPE_AUDIT_LOG_READ},
    rules::{
        AdvSecReadStatus, AlertGroupSummary, JudgedAdvSecEnablement, JudgedAdvSecSecrets,
        JudgedAdvSecVulns, JudgedAuditing, JudgedCollectionAdmins, JudgedCreatorVote,
        JudgedMinReviewers, JudgedProjectVisibility, Receipt, ReceiptCheckEntry, RunCheckSummary,
        RunSettings,
        auditing_streams::{
            self, AuditStreamsReadStatus, AuditingProbeStatus, JudgedAuditingStreams,
        },
        pr_approval::{self, ObservedPullRequest, RetrospectiveApproval},
    },
    store::{
        Claim, KnownIdentityInput, ObservedPrAuthor, RepositoryDecision, StoredConnection,
        StoredRepository,
    },
};
use crate::{
    access::{self, AccessPolicy},
    config::{self, invalid_setting},
    connector_contract::{
        CheckResult, Coverage, CoverageReason, Observation, Outcome, Provider, Target, health,
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store::{self as contract_store, StoreError},
    },
    connector_inventory, hr_roster, secret_file,
    server_secret::{self, EncryptionSecret, Purpose},
    valid_id,
};

pub(crate) const ENV_WORKSPACE: &str = "OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE";
pub(crate) const ENV_MANAGED_IDENTITY: &str = "OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY";
pub(crate) const ENV_CLIENT_ID: &str = "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_ID";
pub(crate) const ENV_CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_SECRET_FILE";
pub(crate) const ENV_CLIENT_CERTIFICATE_FILE: &str =
    "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_CERTIFICATE_FILE";
pub(crate) const ENV_PAT_FILE: &str = "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE";
pub(crate) const ENV_DELEGATED_TOKEN_FILE: &str =
    "OPEN_COMPLIANCE_AZURE_DEVOPS_DELEGATED_TOKEN_FILE";

/// AES-256-GCM key derived from the server encryption secret for sealing Azure DevOps
/// credentials at rest. Its bytes never leave this value or print.
pub(crate) struct TokenSeal(LessSafeKey);

impl fmt::Debug for TokenSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSeal(..)")
    }
}

fn aad(workspace: &str, organization: &str) -> Vec<u8> {
    let mut aad = workspace.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(organization.as_bytes());
    aad
}

impl TokenSeal {
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::AzureDevopsCredential))
    }

    pub(crate) fn seal(
        &self,
        workspace: &str,
        organization: &str,
        secret: &SecretMaterial,
    ) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, organization), secret.as_bytes()).ok()
    }

    pub(crate) fn open(
        &self,
        workspace: &str,
        organization: &str,
        auth_kind: AuthKind,
        sealed: &[u8],
    ) -> Option<SecretMaterial> {
        server_secret::open(&self.0, &aad(workspace, organization), sealed, |plain| {
            SecretMaterial::from_opened_for(auth_kind, plain)
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn fixture_seal() -> Arc<Self> {
        Arc::new(Self::new(&EncryptionSecret::from_bytes(&[7u8; 32])))
    }
}

/// Deployment-level Azure DevOps Services configuration loaded from operator environment settings.
/// Credentials are sourced exclusively from server-managed files (`OPEN_COMPLIANCE_AZURE_DEVOPS_*_FILE`)
/// or deployment-configured Azure Managed Identity (`OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY`),
/// never from HTTP request bodies.
pub struct Config {
    workspace: String,
    auth_kind: AuthKind,
    secret_file: Option<PathBuf>,
    managed_identity_client_id: Option<String>,
    seal: Option<Arc<TokenSeal>>,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AzureDevopsConfig")
            .field("workspace", &self.workspace)
            .field("auth_kind", &self.auth_kind)
            .field("has_secret_file", &self.secret_file.is_some())
            .field(
                "has_managed_identity_client_id",
                &self.managed_identity_client_id.is_some(),
            )
            .field("has_seal", &self.seal.is_some())
            .finish()
    }
}

impl Config {
    /// Loads and validates Azure DevOps deployment settings from the process environment.
    /// Returns `Ok(None)` when none of the `OPEN_COMPLIANCE_AZURE_DEVOPS_*` settings are set.
    pub fn load(policy: &AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::load_with(
            policy,
            shared_oidc,
            &config::setting,
            server_secret::configure,
        )
    }

    /// Loads and validates Azure DevOps deployment settings using the supplied `lookup` and
    /// encryption-secret loader (for deterministic testing and `check-deployment`).
    pub fn load_with(
        policy: &AccessPolicy,
        shared_oidc: bool,
        lookup: config::Lookup<'_>,
        secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
    ) -> io::Result<Option<Arc<Self>>> {
        let workspace = lookup(ENV_WORKSPACE);
        let managed_identity_raw = lookup(ENV_MANAGED_IDENTITY);
        let client_id_raw = lookup(ENV_CLIENT_ID);
        let client_secret_file = lookup(ENV_CLIENT_SECRET_FILE);
        let client_cert_file = lookup(ENV_CLIENT_CERTIFICATE_FILE);
        let pat_file = lookup(ENV_PAT_FILE);
        let delegated_token_file = lookup(ENV_DELEGATED_TOKEN_FILE);

        let managed_identity_explicit_false = managed_identity_raw
            .as_deref()
            .map(str::trim)
            .is_some_and(|raw| raw.eq_ignore_ascii_case("false") || raw == "0");

        if workspace.is_none()
            && (managed_identity_raw.is_none() || managed_identity_explicit_false)
            && client_id_raw.is_none()
            && client_secret_file.is_none()
            && client_cert_file.is_none()
            && pat_file.is_none()
            && delegated_token_file.is_none()
        {
            return Ok(None);
        }

        if policy.public_demo {
            return Err(io::Error::other(
                "Azure DevOps connector is not allowed in public demo",
            ));
        }
        if policy.approval_example {
            return Err(io::Error::other(
                "Azure DevOps connector is not allowed in approval example",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "Azure DevOps connector requires shared OIDC sign-in",
            ));
        }

        let Some(workspace) = workspace
            .map(|w| w.trim().to_owned())
            .filter(|w| valid_id(w) && w != access::DEMO_WORKSPACE)
        else {
            return Err(invalid_setting(ENV_WORKSPACE, "is missing or invalid"));
        };

        let managed_identity = match managed_identity_raw.as_deref().map(str::trim) {
            None => false,
            Some(raw) if raw.eq_ignore_ascii_case("true") || raw == "1" => true,
            Some(raw) if raw.eq_ignore_ascii_case("false") || raw == "0" => false,
            Some(_) => {
                return Err(invalid_setting(
                    ENV_MANAGED_IDENTITY,
                    "must be true, false, 1, or 0",
                ));
            }
        };

        let mut sources: Vec<(AuthKind, Option<PathBuf>, &'static str)> = Vec::new();
        if managed_identity {
            sources.push((AuthKind::EntraManagedIdentity, None, ENV_MANAGED_IDENTITY));
        }
        if let Some(path) = client_secret_file {
            sources.push((
                AuthKind::EntraClientSecret,
                Some(PathBuf::from(path)),
                ENV_CLIENT_SECRET_FILE,
            ));
        }
        if let Some(path) = client_cert_file {
            sources.push((
                AuthKind::EntraClientCertificate,
                Some(PathBuf::from(path)),
                ENV_CLIENT_CERTIFICATE_FILE,
            ));
        }
        if let Some(path) = pat_file {
            sources.push((AuthKind::Pat, Some(PathBuf::from(path)), ENV_PAT_FILE));
        }
        if let Some(path) = delegated_token_file {
            sources.push((
                AuthKind::DelegatedToken,
                Some(PathBuf::from(path)),
                ENV_DELEGATED_TOKEN_FILE,
            ));
        }

        if sources.len() != 1 {
            return Err(io::Error::other(
                "configure exactly one Azure DevOps credential source",
            ));
        }
        let (auth_kind, secret_file, source_env) = sources.remove(0);

        let managed_identity_client_id = match client_id_raw {
            Some(raw) => {
                let trimmed = raw.trim().to_owned();
                if auth_kind != AuthKind::EntraManagedIdentity || !auth::valid_guid(&trimmed) {
                    return Err(invalid_setting(
                        ENV_CLIENT_ID,
                        "must be a valid GUID and may only be set when managed identity is enabled",
                    ));
                }
                Some(trimmed)
            }
            None => None,
        };

        if let Some(ref path) = secret_file {
            let buffer = secret_file::read_blocking(path).map_err(|_| {
                invalid_setting(
                    source_env,
                    "could not be read or is not a valid regular file",
                )
            })?;
            let Some(material) = SecretMaterial::parse_for(auth_kind, buffer.as_str()) else {
                drop(buffer);
                return Err(invalid_setting(
                    source_env,
                    if auth_kind == AuthKind::EntraClientCertificate {
                        "does not hold a valid RSA private key and X.509 certificate PEM"
                    } else {
                        "is empty, contains control characters, or exceeds size limit"
                    },
                ));
            };
            drop(material);
            drop(buffer);
        }

        let seal = if auth_kind == AuthKind::EntraManagedIdentity {
            // Secretless managed identity works without OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE.
            None
        } else {
            let encryption_secret = secret()
                .map_err(|_| {
                    invalid_setting(
                        "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                        "could not be read or is invalid",
                    )
                })?
                .ok_or_else(|| {
                    invalid_setting(
                        "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                        "is required for file-based Azure DevOps credentials",
                    )
                })?;
            Some(Arc::new(TokenSeal::new(&encryption_secret)))
        };

        Ok(Some(Arc::new(Self {
            workspace,
            auth_kind,
            secret_file,
            managed_identity_client_id,
            seal,
        })))
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn auth_kind(&self) -> AuthKind {
        self.auth_kind
    }

    pub fn secret_file(&self) -> Option<&Path> {
        self.secret_file.as_deref()
    }

    pub fn managed_identity_client_id(&self) -> Option<&str> {
        self.managed_identity_client_id.as_deref()
    }

    pub(crate) fn seal(&self) -> Option<&TokenSeal> {
        self.seal.as_deref()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn has_seal(&self) -> bool {
        self.seal.is_some()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_file(
        workspace: impl Into<String>,
        auth_kind: AuthKind,
        secret_file: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.into(),
            auth_kind,
            secret_file: Some(secret_file),
            managed_identity_client_id: None,
            seal: Some(TokenSeal::fixture_seal()),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_managed_identity(
        workspace: impl Into<String>,
        client_id: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.into(),
            auth_kind: AuthKind::EntraManagedIdentity,
            secret_file: None,
            managed_identity_client_id: client_id,
            seal: None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureDevopsTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

impl Trigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureDevopsFailure)]
pub enum Failure {
    CredentialUnreadable,
    CredentialRefused,
    MissingPermission,
    RateLimited,
    Unavailable,
}

impl Failure {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CredentialUnreadable => "credential_unreadable",
            Self::CredentialRefused => "credential_refused",
            Self::MissingPermission => "missing_permission",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug)]
pub enum RunError {
    Failure(Failure),
    Store(StoreError),
    Database(sqlx::Error),
}

impl From<sqlx::Error> for RunError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

impl From<StoreError> for RunError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShortCircuit {
    Authentication,
    RateLimited,
}

fn short_circuit_for(err: &SourceError) -> Option<ShortCircuit> {
    match err {
        SourceError::Authentication => Some(ShortCircuit::Authentication),
        SourceError::RateLimited { .. } => Some(ShortCircuit::RateLimited),
        _ => None,
    }
}

/// All raw HTTP observations captured during one Azure DevOps collection run (no DB tx open).
struct ObservedRun {
    short_circuit: Option<ShortCircuit>,
    projects: Result<Vec<Project>, SourceError>,
    discovered_repos: Result<Vec<Repository>, SourceError>,
    auditing: Result<AuditLogSample, SourceError>,
    audit_read_perm: Option<bool>,
    audit_streams: Option<Result<Vec<AuditStream>, SourceError>>,
    collection_admins: Result<CollectionAdminExpansion, SourceError>,
    user_entitlements: Result<UserEntitlementsListing, SourceError>,
    repo_observations: BTreeMap<String, RepoObservation>,
}

struct RepoObservation {
    observed_branch: Option<String>,
    window_from: DateTime<Utc>,
    prs: Result<Vec<ObservedPullRequest>, SourceError>,
    min_reviewer_policies: Result<Vec<PolicyConfiguration>, SourceError>,
    advsec_enablement: Result<AdvSecEnablement, SourceError>,
    advsec_dep_alerts: Option<Result<Vec<AdvSecAlert>, SourceError>>,
    advsec_code_alerts: Option<Result<Vec<AdvSecAlert>, SourceError>>,
    advsec_secret_alerts: Option<Result<Vec<AdvSecAlert>, SourceError>>,
}

/// Checks whether a PR already has a qualifying independent non-container approval and no `-10`.
/// Mirrors `rules::pr_approval` creator matching (both identity ID and `uniqueName`) so labels are
/// always fetched whenever approval independence is not guaranteed.
pub(crate) fn pr_needs_labels(pr: &PullRequest) -> bool {
    let (Some(creator), Some(reviewers)) = (&pr.created_by, pr.reviewers.as_deref()) else {
        return true;
    };
    let mut has_approval = false;
    for rev in reviewers {
        if rev.vote == Some(constants::VOTE_REJECTED) {
            return false;
        }
        if !rev.is_container.unwrap_or(false)
            && !rev.has_declined.unwrap_or(false)
            && matches!(
                rev.vote,
                Some(constants::VOTE_APPROVED | constants::VOTE_APPROVED_WITH_SUGGESTIONS)
            )
        {
            let same_id = rev
                .id
                .as_deref()
                .is_none_or(|id| id.trim().eq_ignore_ascii_case(creator.id.trim()));
            let same_unique = match (
                rev.unique_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                creator
                    .unique_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                (Some(rev_u), Some(cr_u)) => rev_u.eq_ignore_ascii_case(cr_u),
                _ => false,
            };
            if !same_id && !same_unique {
                has_approval = true;
            }
        }
    }
    !has_approval
}

fn observed_for_response_too_large(
    stored_repos: &[StoredRepository],
    checkpoints: &BTreeMap<String, (String, DateTime<Utc>)>,
    default_window_from: DateTime<Utc>,
) -> ObservedRun {
    let mut repo_observations = BTreeMap::new();
    for repo in stored_repos
        .iter()
        .filter(|r| r.parsed_decision() == Some(RepositoryDecision::Selected))
    {
        let production_branch = repo.effective_production_branch();
        let window_from = match production_branch.as_deref() {
            Some(branch) => checkpoints
                .get(&repo.repository_id)
                .filter(|(saved_branch, _)| saved_branch == branch)
                .map(|(_, ts)| *ts)
                .unwrap_or(default_window_from),
            None => default_window_from,
        };
        repo_observations.insert(
            repo.repository_id.clone(),
            RepoObservation {
                observed_branch: production_branch,
                window_from,
                prs: Err(SourceError::ResponseTooLarge),
                min_reviewer_policies: Err(SourceError::ResponseTooLarge),
                advsec_enablement: Err(SourceError::ResponseTooLarge),
                advsec_dep_alerts: None,
                advsec_code_alerts: None,
                advsec_secret_alerts: None,
            },
        );
    }
    ObservedRun {
        short_circuit: None,
        projects: Err(SourceError::ResponseTooLarge),
        discovered_repos: Err(SourceError::ResponseTooLarge),
        auditing: Err(SourceError::ResponseTooLarge),
        audit_read_perm: None,
        audit_streams: Some(Err(SourceError::ResponseTooLarge)),
        collection_admins: Err(SourceError::ResponseTooLarge),
        user_entitlements: Err(SourceError::ResponseTooLarge),
        repo_observations,
    }
}

fn empty_observed_run(short_circuit: ShortCircuit) -> ObservedRun {
    let err = match short_circuit {
        ShortCircuit::Authentication => SourceError::Authentication,
        ShortCircuit::RateLimited => SourceError::RateLimited { retry_after: None },
    };
    ObservedRun {
        short_circuit: Some(short_circuit),
        projects: Err(err.clone()),
        discovered_repos: Err(err.clone()),
        auditing: Err(err.clone()),
        audit_read_perm: None,
        audit_streams: None,
        collection_admins: Err(err.clone()),
        user_entitlements: Err(err),
        repo_observations: BTreeMap::new(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn observe(
    client: &AdoClient,
    stored_repos: &[StoredRepository],
    retro_map: &BTreeMap<(String, i64), RetrospectiveApproval>,
    checkpoints: &BTreeMap<String, (String, DateTime<Utc>)>,
    open_emergency: &BTreeMap<String, Vec<ObservedPullRequest>>,
    default_window_from: DateTime<Utc>,
    as_of: DateTime<Utc>,
    deadline: Instant,
) -> ObservedRun {
    let projects = client.projects(deadline).await;
    if let Err(ref err) = projects
        && let Some(sc) = short_circuit_for(err)
    {
        return empty_observed_run(sc);
    }

    let mut discovered_repos: Result<Vec<Repository>, SourceError> =
        Err(SourceError::Unavailable {
            detail: "projects listing failed before repositories could be discovered".to_owned(),
        });
    let mut queried_enablement_projects: BTreeSet<String> = BTreeSet::new();
    let mut project_enablements: BTreeMap<String, AdvSecEnablement> = BTreeMap::new();
    let mut project_enablement_errors: BTreeMap<String, SourceError> = BTreeMap::new();

    if let Ok(ref project_list) = projects {
        let mut all_repos = Vec::new();
        let mut repo_err: Option<SourceError> = None;
        for project in project_list {
            match client
                .repositories(&project.id, &project.name, deadline)
                .await
            {
                Ok(mut repos) => all_repos.append(&mut repos),
                Err(err) => {
                    if let Some(sc) = short_circuit_for(&err) {
                        return empty_observed_run(sc);
                    }
                    repo_err = Some(err);
                    break;
                }
            }
        }
        discovered_repos = match repo_err {
            Some(err) => Err(err),
            None => Ok(all_repos),
        };
    }

    let audit_start = as_of
        .checked_sub_signed(Duration::days(i64::from(AUDIT_RETENTION_DAYS)))
        .unwrap_or(default_window_from);
    let auditing = match client.audit_log_sample(audit_start, as_of, deadline).await {
        Err(SourceError::RateLimited { .. }) => {
            return empty_observed_run(ShortCircuit::RateLimited);
        }
        Err(SourceError::Authentication) if projects.is_ok() => {
            // `projects()` already proved the credential itself is valid; HTTP 401 on the
            // Auditing host means the token lacks `vso.auditlog` / `View audit log` rather than
            // an expired credential. Record a per-check permission gap instead of aborting the run.
            Err(SourceError::missing_permission(
                SCOPE_AUDIT_LOG_READ,
                "Azure DevOps returned HTTP 401 Unauthorized on the Auditing API; grant the vso.auditlog scope and View audit log permission",
            ))
        }
        Err(SourceError::Authentication) => {
            return empty_observed_run(ShortCircuit::Authentication);
        }
        other => other,
    };
    let audit_read_perm = match &auditing {
        Ok(sample) if sample.entry_count > 0 || sample.has_more => Some(true),
        Err(SourceError::AuditingUnavailable | SourceError::AuditingDisabled) => None,
        _ => match client.audit_log_read_permission(deadline).await {
            Ok(perm) => perm,
            Err(err) => {
                if let Some(sc) = short_circuit_for(&err) {
                    return empty_observed_run(sc);
                }
                None
            }
        },
    };
    let audit_streams = if auditing.is_ok() {
        let streams = match client.audit_streams(deadline).await {
            Err(SourceError::RateLimited { .. }) => {
                return empty_observed_run(ShortCircuit::RateLimited);
            }
            Err(SourceError::Authentication) if projects.is_ok() => {
                Err(SourceError::missing_permission(
                    SCOPE_AUDIT_LOG_READ,
                    "Azure DevOps returned HTTP 401 Unauthorized on Audit Streams; grant the vso.auditlog scope and View audit log permission",
                ))
            }
            Err(SourceError::Authentication) => {
                return empty_observed_run(ShortCircuit::Authentication);
            }
            other => other,
        };
        Some(streams)
    } else {
        None
    };

    let collection_admins = client.expand_collection_admins(deadline).await;
    if let Err(ref err) = collection_admins
        && let Some(sc) = short_circuit_for(err)
    {
        return empty_observed_run(sc);
    }

    let user_entitlements = client.user_entitlements(deadline).await;
    if let Err(ref err) = user_entitlements
        && let Some(sc) = short_circuit_for(err)
    {
        return empty_observed_run(sc);
    }

    // Build effective selected repositories list (using updated project/name if discovered).
    let discovered_by_id: BTreeMap<String, &Repository> = discovered_repos
        .as_ref()
        .map(|list| list.iter().map(|r| (r.id.clone(), r)).collect())
        .unwrap_or_default();

    let mut repo_observations = BTreeMap::new();

    for repo in stored_repos
        .iter()
        .filter(|r| r.parsed_decision() == Some(RepositoryDecision::Selected))
    {
        let project_name = match discovered_by_id.get(&repo.repository_id) {
            Some(fresh) => fresh.project_name.clone(),
            None => repo.project_name.clone(),
        };
        let production_branch = repo.effective_production_branch();
        let repo_window_from = match production_branch.as_deref() {
            Some(branch) => checkpoints
                .get(&repo.repository_id)
                .filter(|(saved_branch, _)| saved_branch == branch)
                .map(|(_, ts)| *ts)
                .unwrap_or(default_window_from),
            None => default_window_from,
        };

        let (prs, min_reviewer_policies) = match production_branch.as_deref() {
            Some(target_ref) => {
                let raw_prs = client
                    .completed_pull_requests(
                        &project_name,
                        &repo.repository_id,
                        target_ref,
                        repo_window_from,
                        as_of,
                        deadline,
                    )
                    .await;
                let prs = match raw_prs {
                    Ok(list) => {
                        let mut by_id: BTreeMap<i64, ObservedPullRequest> = BTreeMap::new();
                        let mut pr_fetch_err: Option<SourceError> = None;
                        for mut pr in list {
                            if pr.completion_options.is_none() {
                                match client
                                    .pull_request_detail(
                                        &project_name,
                                        &repo.repository_id,
                                        pr.pull_request_id,
                                        deadline,
                                    )
                                    .await
                                {
                                    Ok(detail) => {
                                        pr.completion_options = detail.completion_options;
                                        if pr.closed_by.is_none() {
                                            pr.closed_by = detail.closed_by;
                                        }
                                    }
                                    Err(err) => {
                                        if let Some(sc) = short_circuit_for(&err) {
                                            return empty_observed_run(sc);
                                        }
                                        pr_fetch_err = Some(err);
                                        break;
                                    }
                                }
                            }
                            let labels = if pr_needs_labels(&pr) {
                                match client
                                    .pull_request_labels(
                                        &project_name,
                                        &repo.repository_id,
                                        pr.pull_request_id,
                                        deadline,
                                    )
                                    .await
                                {
                                    Ok(list) => Some(list),
                                    Err(err) => {
                                        if let Some(sc) = short_circuit_for(&err) {
                                            return empty_observed_run(sc);
                                        }
                                        pr_fetch_err = Some(err);
                                        break;
                                    }
                                }
                            } else {
                                Some(Vec::new())
                            };
                            let retro = retro_map
                                .get(&(repo.repository_id.clone(), pr.pull_request_id))
                                .cloned();
                            by_id.insert(
                                pr.pull_request_id,
                                ObservedPullRequest {
                                    pull_request: pr,
                                    labels,
                                    retrospective_approval: retro,
                                },
                            );
                        }
                        if let Some(err) = pr_fetch_err {
                            Err(err)
                        } else {
                            // Merge carried-forward open emergency PRs targeting the same
                            // production branch so they stay evaluated until approved or expired.
                            if let Some(retained) = open_emergency.get(&repo.repository_id) {
                                for item in retained {
                                    let pr_id = item.pull_request.pull_request_id;
                                    let same_branch = item
                                        .pull_request
                                        .target_ref_name
                                        .as_deref()
                                        .and_then(rules::normalize_ref_name)
                                        .as_deref()
                                        == Some(target_ref);
                                    if same_branch && !by_id.contains_key(&pr_id) {
                                        let mut refreshed = item.clone();
                                        refreshed.retrospective_approval = retro_map
                                            .get(&(repo.repository_id.clone(), pr_id))
                                            .cloned()
                                            .or(refreshed.retrospective_approval);
                                        by_id.insert(pr_id, refreshed);
                                    }
                                }
                            }
                            Ok(by_id.into_values().collect())
                        }
                    }
                    Err(err) => {
                        if let Some(sc) = short_circuit_for(&err) {
                            return empty_observed_run(sc);
                        }
                        Err(err)
                    }
                };

                let policies = client
                    .min_reviewer_policies(&project_name, &repo.repository_id, target_ref, deadline)
                    .await;
                if let Err(ref err) = policies
                    && let Some(sc) = short_circuit_for(err)
                {
                    return empty_observed_run(sc);
                }
                (prs, policies)
            }
            None => (Ok(Vec::new()), Ok(Vec::new())),
        };

        // Query project-level AdvSec enablement at most once per project; fall back per repo.
        if queried_enablement_projects.insert(project_name.clone()) {
            match client
                .project_advsec_enablement(&project_name, deadline)
                .await
            {
                Ok(list) => {
                    for item in list {
                        if let Some(ref rid) = item.repository_id {
                            project_enablements.insert(rid.clone(), item);
                        }
                    }
                }
                Err(err) => {
                    if let Some(sc) = short_circuit_for(&err) {
                        return empty_observed_run(sc);
                    }
                    project_enablement_errors.insert(project_name.clone(), err);
                }
            }
        }

        let advsec_enablement = if let Some(found) = project_enablements.get(&repo.repository_id) {
            Ok(found.clone())
        } else {
            match client
                .repo_advsec_enablement(&project_name, &repo.repository_id, deadline)
                .await
            {
                Ok(e) => Ok(e),
                // Preserve OutOfLicence (`AdvSecNotEnabled`) from repo fallback instead of
                // overwriting with a project-level `MissingPermission`.
                Err(SourceError::AdvSecNotEnabled) => Err(SourceError::AdvSecNotEnabled),
                Err(err) => {
                    if let Some(sc) = short_circuit_for(&err) {
                        return empty_observed_run(sc);
                    }
                    Err(project_enablement_errors
                        .get(&project_name)
                        .cloned()
                        .unwrap_or(err))
                }
            }
        };

        let (advsec_dep_alerts, advsec_code_alerts) = match &advsec_enablement {
            Ok(e) if e.code_security_enabled == Some(true) => {
                let dep = client
                    .advsec_alerts(
                        &project_name,
                        &repo.repository_id,
                        AdvSecAlertType::Dependency,
                        deadline,
                    )
                    .await;
                if let Err(ref err) = dep
                    && let Some(sc) = short_circuit_for(err)
                {
                    return empty_observed_run(sc);
                }
                let code = client
                    .advsec_alerts(
                        &project_name,
                        &repo.repository_id,
                        AdvSecAlertType::Code,
                        deadline,
                    )
                    .await;
                if let Err(ref err) = code
                    && let Some(sc) = short_circuit_for(err)
                {
                    return empty_observed_run(sc);
                }
                (Some(dep), Some(code))
            }
            _ => (None, None),
        };

        let advsec_secret_alerts = match &advsec_enablement {
            Ok(e) if e.secret_protection_enabled == Some(true) => {
                let sec = client
                    .advsec_alerts(
                        &project_name,
                        &repo.repository_id,
                        AdvSecAlertType::Secret,
                        deadline,
                    )
                    .await;
                if let Err(ref err) = sec
                    && let Some(sc) = short_circuit_for(err)
                {
                    return empty_observed_run(sc);
                }
                Some(sec)
            }
            _ => None,
        };

        repo_observations.insert(
            repo.repository_id.clone(),
            RepoObservation {
                observed_branch: production_branch,
                window_from: repo_window_from,
                prs,
                min_reviewer_policies,
                advsec_enablement,
                advsec_dep_alerts,
                advsec_code_alerts,
                advsec_secret_alerts,
            },
        );
    }

    ObservedRun {
        short_circuit: None,
        projects,
        discovered_repos,
        auditing,
        audit_read_perm,
        audit_streams,
        collection_admins,
        user_entitlements,
        repo_observations,
    }
}

/// Re-validates stored connection parameters and endpoints on every run, ensuring production
/// builds never call custom API/token URLs and managed identity can only run when enabled in the
/// deployment [`Config`].
fn build_run_target(
    stored: &StoredConnection,
    config: &Config,
) -> Result<(Hosts, Credentials), Failure> {
    if !client::valid_organization(&stored.organization) {
        return Err(Failure::CredentialUnreadable);
    }
    let auth_kind = stored
        .parsed_auth_kind()
        .ok_or(Failure::CredentialUnreadable)?;
    if auth_kind != config.auth_kind() {
        return Err(Failure::CredentialUnreadable);
    }

    let (tenant_id, client_id, secret) = if auth_kind == AuthKind::EntraManagedIdentity {
        let expected_client_id = config.managed_identity_client_id().map(str::to_owned);
        if let Some(ref cid) = expected_client_id
            && !auth::valid_guid(cid)
        {
            return Err(Failure::CredentialUnreadable);
        }
        if stored.client_id.as_deref() != expected_client_id.as_deref() {
            return Err(Failure::CredentialUnreadable);
        }
        (None, expected_client_id, None)
    } else {
        if auth_kind.requires_tenant_and_client() {
            let tid = stored
                .tenant_id
                .as_deref()
                .filter(|v| auth::valid_tenant_id(v))
                .ok_or(Failure::CredentialUnreadable)?;
            let cid = stored
                .client_id
                .as_deref()
                .filter(|v| auth::valid_guid(v))
                .ok_or(Failure::CredentialUnreadable)?;
            let _ = (tid, cid);
        }
        let seal = config.seal().ok_or(Failure::CredentialUnreadable)?;
        let sealed = stored
            .sealed_secret
            .as_deref()
            .ok_or(Failure::CredentialUnreadable)?;
        let opened = seal
            .open(
                &stored.workspace_id,
                &stored.organization,
                auth_kind,
                sealed,
            )
            .ok_or(Failure::CredentialUnreadable)?;
        (
            stored.tenant_id.clone(),
            stored.client_id.clone(),
            Some(opened),
        )
    };

    #[cfg(not(any(test, feature = "test-support")))]
    let (hosts, token_endpoint_url) = {
        if stored.api_base_url.is_some() || stored.token_endpoint_url.is_some() {
            return Err(Failure::CredentialUnreadable);
        }
        (Hosts::production(), None)
    };

    #[cfg(any(test, feature = "test-support"))]
    let (hosts, token_endpoint_url) = {
        let parse_loopback = |raw: &str| -> Result<url::Url, Failure> {
            let url = client::parse_base_url(raw, true).ok_or(Failure::CredentialUnreadable)?;
            match url.host_str() {
                Some("127.0.0.1" | "localhost" | "::1" | "[::1]") => Ok(url),
                _ => Err(Failure::CredentialUnreadable),
            }
        };
        let hosts = match stored.api_base_url.as_deref() {
            Some(raw) => Hosts::from_single_base(parse_loopback(raw)?),
            None => Hosts::production(),
        };
        let token_endpoint_url = match stored.token_endpoint_url.as_deref() {
            Some(raw) => Some(parse_loopback(raw)?),
            None => None,
        };
        (hosts, token_endpoint_url)
    };

    Ok((
        hosts,
        Credentials {
            auth_kind,
            tenant_id,
            client_id,
            secret,
            token_endpoint_url,
        },
    ))
}

async fn record_failed_run(
    pool: &PgPool,
    claim: &Claim,
    organization: &str,
    trigger: Trigger,
    requested_by: Option<&str>,
    started_at: DateTime<Utc>,
    failure: Failure,
) -> Result<(), RunError> {
    let finished_at = Utc::now().max(started_at);
    let mut tx = pool.begin().await?;
    // Canonical lock order (325-56): hold `connector_inventory` FOR SHARE before locking
    // `azure_devops_connections` FOR UPDATE.
    if connector_inventory::disconnected_held(&mut tx, &claim.workspace_id, Provider::AzureDevops)
        .await?
        || !store::still_connected(&mut tx, &claim.workspace_id, claim.claim_fence).await?
    {
        store::release_lease(&mut tx, claim).await?;
        tx.commit().await?;
        return Ok(());
    }
    let receipt = Receipt {
        organization: organization.to_owned(),
        started_at,
        finished_at,
        pr_receipts: Vec::new(),
        entries: Vec::new(),
    };
    store::record_run(
        &mut tx,
        &claim.workspace_id,
        store::NewRun {
            organization,
            trigger,
            requested_by,
            started_at,
            finished_at,
            complete: false,
            failure: Some(failure),
            checks: &[],
            receipt: &receipt,
        },
    )
    .await?;
    health::record_change(
        &mut tx,
        &claim.workspace_id,
        Provider::AzureDevops,
        rules::run_health(Some(failure), false, &[]),
    )
    .await?;
    store::release_lease(&mut tx, claim).await?;
    tx.commit().await?;
    Err(RunError::Failure(failure))
}

fn push_receipt_entry(
    entries: &mut Vec<ReceiptCheckEntry>,
    result: &CheckResult,
    judged: serde_json::Value,
) {
    let collection = result.collection();
    entries.push(ReceiptCheckEntry {
        rule_id: collection.rule.id.to_owned(),
        rule_version: collection.rule.version.to_owned(),
        target_id: collection.target.id.clone(),
        target_name: collection.target.name.clone(),
        coverage_state: collection.coverage.state().as_str().to_owned(),
        coverage_reasons: collection.coverage.reasons().to_vec(),
        outcome: result.outcome(),
        settings: result.settings().to_vec(),
        judged,
    });
}

fn coverage_for_error(err: &SourceError) -> (Coverage, CoverageReason) {
    let (reason, _) = rules::coverage_from_source_error(err);
    (Coverage::interrupted(false, reason), reason)
}

fn note_source_error(
    err: &SourceError,
    health_issues: &mut Vec<CoverageReason>,
    all_complete: &mut bool,
) -> Coverage {
    let (cov, reason) = coverage_for_error(err);
    if reason != CoverageReason::OutOfLicence {
        health_issues.push(reason);
        *all_complete = false;
    }
    cov
}

/// Expected Azure DevOps Auditing API limitations documented by Microsoft: non-Entra orgs return
/// 404 (`AuditingUnavailable`) and Entra service principals / managed identities may receive 403
/// on the Auditing API. Keep the exact per-check coverage gap without failing `runs.complete` or
/// degrading overall connector health.
/// https://learn.microsoft.com/en-us/azure/devops/organizations/audit/azure-devops-auditing?view=azure-devops
fn is_expected_auditing_limit(auth_kind: AuthKind, err: &SourceError) -> bool {
    match err {
        SourceError::AuditingUnavailable => true,
        SourceError::MissingPermission { .. } => matches!(
            auth_kind,
            AuthKind::EntraClientSecret
                | AuthKind::EntraClientCertificate
                | AuthKind::EntraManagedIdentity
        ),
        _ => false,
    }
}

fn attach_permission_observation(
    result: CheckResult,
    err: Option<&SourceError>,
    target_name: &str,
    observed_at: DateTime<Utc>,
) -> CheckResult {
    if result.outcome() != Outcome::InsufficientEvidence {
        return result;
    }
    match err {
        Some(SourceError::MissingPermission { scope, detail }) => {
            result.with_observations(vec![Observation {
                key: "missing-permission".to_owned(),
                label: format!("Missing permission: {scope}"),
                detail: detail.clone(),
                source: format!("{}, {target_name}", rules::SOURCE_NAME),
                observed_at,
            }])
        }
        Some(SourceError::ResponseTooLarge) => result.with_observations(vec![Observation {
            key: "response-too-large".to_owned(),
            label: "Response exceeded size limit".to_owned(),
            detail: open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
                .to_owned(),
            source: format!("{}, {target_name}", rules::SOURCE_NAME),
            observed_at,
        }]),
        _ => result,
    }
}

/// Executes one Azure DevOps collection run for `claim`, bounded by `LEASE_SECONDS`, records
/// every check through the shared connector contract, stores the replayable receipt, advances
/// per-repo PR checkpoints on complete listings, updates health, and releases the lease.
pub async fn run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    trigger: Trigger,
    requested_by: Option<&str>,
) -> Result<(), RunError> {
    let started_at = Utc::now();
    let deadline = Instant::now()
        + std::time::Duration::from_secs(
            u64::try_from(LEASE_SECONDS).expect("LEASE_SECONDS is non-negative"),
        );

    // 1. Read workspace configuration and settings without holding a transaction across HTTP.
    let (stored, stored_repos, retro_map, checkpoints, open_emergency, settings, hr) = {
        let mut conn = pool.acquire().await?;
        let Some(stored) = store::connection(&mut conn, &claim.workspace_id, false).await? else {
            store::release_lease(&mut conn, claim).await?;
            return Ok(());
        };
        if stored.is_disconnected()
            || stored.claim_fence != claim.claim_fence
            || connector_inventory::disconnected_held(
                &mut conn,
                &claim.workspace_id,
                Provider::AzureDevops,
            )
            .await?
        {
            store::release_lease(&mut conn, claim).await?;
            return Ok(());
        }
        let repos = store::list_repositories(&mut conn, &claim.workspace_id).await?;
        let retro = store::retrospective_approvals(&mut conn, &claim.workspace_id).await?;
        let checkpoints = store::pr_checkpoints(&mut conn, &claim.workspace_id).await?;
        let open_emergency = store::open_emergency_prs(&mut conn, &claim.workspace_id).await?;
        let settings = RunSettings::resolve(&mut conn, &claim.workspace_id).await?;
        let hr = hr_roster::latest(&mut conn, &claim.workspace_id).await?;
        (
            stored,
            repos,
            retro,
            checkpoints,
            open_emergency,
            settings,
            hr,
        )
    };

    let (hosts, credentials) = match build_run_target(&stored, config) {
        Ok(target) => target,
        Err(failure) => {
            return record_failed_run(
                pool,
                claim,
                &stored.organization,
                trigger,
                requested_by,
                started_at,
                failure,
            )
            .await;
        }
    };
    let auth_kind = credentials.auth_kind;

    let default_window_from = started_at
        .checked_sub_signed(Duration::days(i64::from(AUDIT_RETENTION_DAYS)))
        .unwrap_or(started_at);

    let (observed, run_failure) = match AdoClient::connect(
        hosts,
        stored.organization.clone(),
        &credentials,
        deadline,
    )
    .await
    {
        Ok(client) => {
            drop(credentials);
            // 2. Collect from Azure DevOps with NO DB transaction open, bounded by `deadline`.
            let observed = observe(
                &client,
                &stored_repos,
                &retro_map,
                &checkpoints,
                &open_emergency,
                default_window_from,
                started_at,
                deadline,
            )
            .await;
            (observed, None)
        }
        Err(AuthError::ResponseTooLarge) => {
            drop(credentials);
            (
                observed_for_response_too_large(&stored_repos, &checkpoints, default_window_from),
                Some(Failure::Unavailable),
            )
        }
        Err(AuthError::Unreadable | AuthError::InvalidConfig) => {
            return record_failed_run(
                pool,
                claim,
                &stored.organization,
                trigger,
                requested_by,
                started_at,
                Failure::CredentialUnreadable,
            )
            .await;
        }
        Err(AuthError::Refused) => {
            return record_failed_run(
                pool,
                claim,
                &stored.organization,
                trigger,
                requested_by,
                started_at,
                Failure::CredentialRefused,
            )
            .await;
        }
        Err(AuthError::Unavailable) => {
            return record_failed_run(
                pool,
                claim,
                &stored.organization,
                trigger,
                requested_by,
                started_at,
                Failure::Unavailable,
            )
            .await;
        }
    };

    if let Some(sc) = observed.short_circuit {
        let failure = match sc {
            ShortCircuit::Authentication => Failure::CredentialRefused,
            ShortCircuit::RateLimited => Failure::RateLimited,
        };
        return record_failed_run(
            pool,
            claim,
            &stored.organization,
            trigger,
            requested_by,
            started_at,
            failure,
        )
        .await;
    }

    let finished_at = Utc::now().max(started_at);

    // 3. Persist atomically only if still connected under the same claim_fence and inventory.
    // Canonical lock order (325-56): `connector_inventory` (FOR SHARE) before
    // `azure_devops_connections` (FOR UPDATE), then `azure_devops_repositories`.
    let mut tx = pool.begin().await?;
    if connector_inventory::disconnected_held(&mut tx, &claim.workspace_id, Provider::AzureDevops)
        .await?
        || !store::still_connected(&mut tx, &claim.workspace_id, claim.claim_fence).await?
    {
        store::release_lease(&mut tx, claim).await?;
        tx.commit().await?;
        return Ok(());
    }

    if let Ok(ref projects) = observed.projects {
        store::record_discovered_projects(&mut tx, &claim.workspace_id, projects).await?;
    }
    let repos_listing_complete = if let Ok(ref discovered) = observed.discovered_repos {
        store::record_discovered_repositories(&mut tx, &claim.workspace_id, discovered).await?;
        true
    } else {
        false
    };
    let current_repos = store::list_repositories_locked(&mut tx, &claim.workspace_id).await?;

    let org_target = Target {
        id: stored.organization.clone(),
        name: stored.organization.clone(),
    };

    let mut check_results: Vec<(CheckResult, serde_json::Value)> = Vec::new();
    let mut pr_receipts = Vec::new();
    let mut health_issues: Vec<CoverageReason> = Vec::new();
    let mut all_complete = true;

    // Rule 8: ado-in-scope-repositories-covered (org)
    {
        let cov = match &observed.discovered_repos {
            Ok(_) => Coverage::complete(),
            Err(err) => note_source_error(err, &mut health_issues, &mut all_complete),
        };
        let (judged, details) = store::repo_coverage_judged(&current_repos, repos_listing_complete);
        let judged_val = serde_json::to_value(&judged).expect("JudgedRepoCoverage serializes");
        let res = attach_permission_observation(
            rules::repos_covered_check(
                &claim.workspace_id,
                org_target.clone(),
                &judged,
                &details,
                cov,
                started_at,
                finished_at,
            ),
            observed.discovered_repos.as_ref().err(),
            &org_target.name,
            finished_at,
        );
        check_results.push((res, judged_val));
    }

    // Rule 4: ado-auditing-on (org)
    {
        let (cov, judged, perm_err) = match &observed.auditing {
            Ok(sample) => (
                Coverage::complete(),
                JudgedAuditing {
                    audit_log_read: true,
                    entry_count: sample.entry_count,
                    has_more: sample.has_more,
                    read_permission: observed.audit_read_perm,
                    auditing_policy_confirmed: stored.auditing_policy_confirmed.clone(),
                    api_note: None,
                    api_auditing_disabled: false,
                },
                None,
            ),
            Err(SourceError::AuditingDisabled) => (
                Coverage::complete(),
                JudgedAuditing {
                    audit_log_read: false,
                    entry_count: 0,
                    has_more: false,
                    read_permission: observed.audit_read_perm,
                    auditing_policy_confirmed: stored.auditing_policy_confirmed.clone(),
                    api_note: Some(
                        "Azure DevOps reported that organisation auditing is turned off".to_owned(),
                    ),
                    api_auditing_disabled: true,
                },
                None,
            ),
            Err(err) => {
                let (_, note) = rules::coverage_from_source_error(err);
                let cov = if is_expected_auditing_limit(auth_kind, err) {
                    coverage_for_error(err).0
                } else {
                    note_source_error(err, &mut health_issues, &mut all_complete)
                };
                (
                    cov,
                    JudgedAuditing {
                        audit_log_read: false,
                        entry_count: 0,
                        has_more: false,
                        read_permission: observed.audit_read_perm,
                        auditing_policy_confirmed: stored.auditing_policy_confirmed.clone(),
                        api_note: Some(note),
                        api_auditing_disabled: false,
                    },
                    Some(err),
                )
            }
        };
        let judged_val = serde_json::to_value(&judged).expect("JudgedAuditing serializes");
        let res = attach_permission_observation(
            rules::auditing_check(org_target.clone(), &judged, cov, started_at, finished_at),
            perm_err,
            &org_target.name,
            finished_at,
        );
        check_results.push((res, judged_val));
    }

    // Rule 12: azure-devops-auditing-and-stream-protection (org)
    {
        struct AuditingStreamsInput<'a> {
            auditing_probe: AuditingProbeStatus,
            entry_count: usize,
            has_more: bool,
            probe_note: Option<String>,
            streams_read: AuditStreamsReadStatus,
            streams_note: Option<String>,
            observed_streams: &'a [AuditStream],
            cov: Coverage,
            perm_err: Option<&'a SourceError>,
        }

        let confirmed_off = stored
            .auditing_policy_confirmed
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("off"));
        let mut synthetic_perm_err: Option<SourceError> = None;
        let input = if confirmed_off {
            AuditingStreamsInput {
                auditing_probe: AuditingProbeStatus::Disabled,
                entry_count: 0,
                has_more: false,
                probe_note: Some(
                    "operator confirmed organisation auditing policy is turned off".to_owned(),
                ),
                streams_read: AuditStreamsReadStatus::NotQueried,
                streams_note: None,
                observed_streams: &[],
                cov: Coverage::complete(),
                perm_err: None,
            }
        } else {
            match &observed.auditing {
                Err(SourceError::AuditingDisabled) => AuditingStreamsInput {
                    auditing_probe: AuditingProbeStatus::Disabled,
                    entry_count: 0,
                    has_more: false,
                    probe_note: Some(
                        "Azure DevOps reported that organisation auditing is turned off".to_owned(),
                    ),
                    streams_read: AuditStreamsReadStatus::NotQueried,
                    streams_note: None,
                    observed_streams: &[],
                    cov: Coverage::complete(),
                    perm_err: None,
                },
                Err(err) => {
                    let (_, note) = rules::coverage_from_source_error(err);
                    let probe = match err {
                        SourceError::MissingPermission { .. } | SourceError::Authentication => {
                            AuditingProbeStatus::MissingPermission
                        }
                        _ => AuditingProbeStatus::Unavailable,
                    };
                    let cov = if is_expected_auditing_limit(auth_kind, err) {
                        coverage_for_error(err).0
                    } else {
                        note_source_error(err, &mut health_issues, &mut all_complete)
                    };
                    AuditingStreamsInput {
                        auditing_probe: probe,
                        entry_count: 0,
                        has_more: false,
                        probe_note: Some(note),
                        streams_read: AuditStreamsReadStatus::NotQueried,
                        streams_note: None,
                        observed_streams: &[],
                        cov,
                        perm_err: Some(err),
                    }
                }
                Ok(sample) => {
                    let is_empty_without_read_perm = sample.entry_count == 0
                        && !sample.has_more
                        && observed.audit_read_perm == Some(false);
                    if is_empty_without_read_perm {
                        let perm = SourceError::missing_permission(
                            SCOPE_AUDIT_LOG_READ,
                            "identity lacks 'View audit log' permission (AuditLog Read); grant vso.auditlog and View audit log",
                        );
                        let cov = if is_expected_auditing_limit(auth_kind, &perm) {
                            coverage_for_error(&perm).0
                        } else {
                            note_source_error(&perm, &mut health_issues, &mut all_complete)
                        };
                        let note = rules::coverage_from_source_error(&perm).1;
                        synthetic_perm_err = Some(perm);
                        AuditingStreamsInput {
                            auditing_probe: AuditingProbeStatus::MissingPermission,
                            entry_count: sample.entry_count,
                            has_more: sample.has_more,
                            probe_note: Some(note),
                            streams_read: AuditStreamsReadStatus::NotQueried,
                            streams_note: None,
                            observed_streams: &[],
                            cov,
                            perm_err: None,
                        }
                    } else {
                        let base_probe = if sample.entry_count > 0 || sample.has_more {
                            AuditingProbeStatus::Enabled
                        } else {
                            AuditingProbeStatus::Empty
                        };
                        match &observed.audit_streams {
                            Some(Ok(list)) => AuditingStreamsInput {
                                auditing_probe: base_probe,
                                entry_count: sample.entry_count,
                                has_more: sample.has_more,
                                probe_note: None,
                                streams_read: AuditStreamsReadStatus::Read,
                                streams_note: None,
                                observed_streams: list.as_slice(),
                                cov: Coverage::complete(),
                                perm_err: None,
                            },
                            Some(Err(SourceError::AuditingDisabled)) => AuditingStreamsInput {
                                auditing_probe: AuditingProbeStatus::Disabled,
                                entry_count: sample.entry_count,
                                has_more: sample.has_more,
                                probe_note: Some(
                                    "Azure DevOps reported that organisation auditing is turned off"
                                        .to_owned(),
                                ),
                                streams_read: AuditStreamsReadStatus::NotQueried,
                                streams_note: None,
                                observed_streams: &[],
                                cov: Coverage::complete(),
                                perm_err: None,
                            },
                            Some(Err(err)) => {
                                let (_, note) = rules::coverage_from_source_error(err);
                                let read_status = match err {
                                    SourceError::MissingPermission { .. }
                                    | SourceError::Authentication => {
                                        AuditStreamsReadStatus::MissingPermission
                                    }
                                    _ => AuditStreamsReadStatus::Unavailable,
                                };
                                let cov = if is_expected_auditing_limit(auth_kind, err) {
                                    coverage_for_error(err).0
                                } else {
                                    note_source_error(err, &mut health_issues, &mut all_complete)
                                };
                                AuditingStreamsInput {
                                    auditing_probe: base_probe,
                                    entry_count: sample.entry_count,
                                    has_more: sample.has_more,
                                    probe_note: None,
                                    streams_read: read_status,
                                    streams_note: Some(note),
                                    observed_streams: &[],
                                    cov,
                                    perm_err: Some(err),
                                }
                            }
                            None => AuditingStreamsInput {
                                auditing_probe: base_probe,
                                entry_count: sample.entry_count,
                                has_more: sample.has_more,
                                probe_note: None,
                                streams_read: AuditStreamsReadStatus::Unavailable,
                                streams_note: Some(
                                    "Azure DevOps Audit Streams endpoint was not queried"
                                        .to_owned(),
                                ),
                                observed_streams: &[],
                                cov: Coverage::interrupted(
                                    false,
                                    CoverageReason::SourceUnavailable,
                                ),
                                perm_err: None,
                            },
                        }
                    }
                }
            }
        };

        let judged = JudgedAuditingStreams::from_observed(
            stored.organization.clone(),
            input.auditing_probe,
            input.entry_count,
            input.has_more,
            stored.auditing_policy_confirmed.clone(),
            input.probe_note,
            input.streams_read,
            input.streams_note,
            input.observed_streams,
        );
        let (res, fitted_judged) = auditing_streams::auditing_and_streams_check(
            &claim.workspace_id,
            org_target.clone(),
            &judged,
            &settings.auditing_streams,
            input.cov,
            started_at,
            finished_at,
        );
        let judged_val =
            serde_json::to_value(&fitted_judged).expect("JudgedAuditingStreams serializes");
        let effective_perm_err = input.perm_err.or(synthetic_perm_err.as_ref());
        let res =
            attach_permission_observation(res, effective_perm_err, &org_target.name, finished_at);
        check_results.push((res, judged_val));
    }

    // Rule 5: ado-collection-admins-approved (org)
    {
        let (cov, judged, unexpanded) = match &observed.collection_admins {
            Ok(exp) => (
                Coverage::complete(),
                JudgedCollectionAdmins::from_expansion(exp),
                exp.unexpanded_groups.as_slice(),
            ),
            Err(err) => (
                note_source_error(err, &mut health_issues, &mut all_complete),
                JudgedCollectionAdmins::incomplete(),
                &[][..],
            ),
        };
        let (res, fitted_judged) = rules::collection_admins_check(
            &claim.workspace_id,
            org_target.clone(),
            &judged,
            unexpanded,
            &settings.collection_admins,
            cov,
            started_at,
            finished_at,
        );
        let judged_val =
            serde_json::to_value(&fitted_judged).expect("JudgedCollectionAdmins serializes");
        let res = attach_permission_observation(
            res,
            observed.collection_admins.as_ref().err(),
            &org_target.name,
            finished_at,
        );
        check_results.push((res, judged_val));
    }

    // Rule 6: ado-users-linked-to-current-people (org)
    {
        let (cov, judged, hr_findings) = match &observed.user_entitlements {
            Ok(listing) => {
                let (judged, findings) = rules::build_judged_users_linked(
                    true,
                    listing.total_count,
                    &listing.users,
                    &hr,
                );
                (Coverage::complete(), judged, findings)
            }
            Err(err) => {
                let (judged, findings) = rules::build_judged_users_linked(false, None, &[], &hr);
                (
                    note_source_error(err, &mut health_issues, &mut all_complete),
                    judged,
                    findings,
                )
            }
        };
        let (res, fitted_judged) = rules::users_linked_check(
            &claim.workspace_id,
            org_target.clone(),
            &judged,
            &hr_findings,
            &settings.users_linked,
            cov,
            started_at,
            finished_at,
        );
        let judged_val =
            serde_json::to_value(&fitted_judged).expect("JudgedUsersLinked serializes");
        let res = attach_permission_observation(
            res,
            observed.user_entitlements.as_ref().err(),
            &org_target.name,
            finished_at,
        );
        check_results.push((res, judged_val));
    }

    // Rule 7: ado-public-projects-approved (per project, or org-level gap if projects failed)
    match &observed.projects {
        Ok(projects) => {
            for project in projects {
                let judged = JudgedProjectVisibility {
                    project_id: project.id.clone(),
                    project_name: project.name.clone(),
                    visibility: project.visibility.clone(),
                };
                let judged_val =
                    serde_json::to_value(&judged).expect("JudgedProjectVisibility serializes");
                let res = rules::public_project_check(
                    Target {
                        id: project.id.clone(),
                        name: project.name.clone(),
                    },
                    &judged,
                    &settings.public_projects,
                    Coverage::complete(),
                    started_at,
                    finished_at,
                );
                check_results.push((res, judged_val));
            }
        }
        Err(err) => {
            let cov = note_source_error(err, &mut health_issues, &mut all_complete);
            let judged = JudgedProjectVisibility {
                project_id: stored.organization.clone(),
                project_name: stored.organization.clone(),
                visibility: None,
            };
            let judged_val =
                serde_json::to_value(&judged).expect("JudgedProjectVisibility serializes");
            let res = attach_permission_observation(
                rules::public_project_check(
                    org_target.clone(),
                    &judged,
                    &settings.public_projects,
                    cov,
                    started_at,
                    finished_at,
                ),
                Some(err),
                &org_target.name,
                finished_at,
            );
            check_results.push((res, judged_val));
        }
    }

    // Per-selected-repository checks (Rules 1, 2, 3, 9, 10, 11)
    let emergency_label_set = settings
        .pr_approval
        .label(pr_approval::PARAM_EMERGENCY_LABEL.key)
        .is_some_and(|s| !s.trim().is_empty());
    let retro_days_set = settings
        .pr_approval
        .days(pr_approval::PARAM_RETRO_DAYS.key)
        .is_some();

    let mut observed_pr_authors: BTreeMap<(String, i64), ObservedPrAuthor> = BTreeMap::new();

    for repo in current_repos
        .iter()
        .filter(|r| r.parsed_decision() == Some(RepositoryDecision::Selected))
    {
        let Some(obs) = observed.repo_observations.get(&repo.repository_id) else {
            continue;
        };
        let repo_target = Target {
            id: repo.repository_id.clone(),
            name: repo.full_name(),
        };
        let production_branch = repo.effective_production_branch();

        // 325-49: Refuse to commit PR/policy checks or advance checkpoints whenever the
        // repository's production_branch changed mid-run while observe() was in flight.
        if obs.observed_branch != production_branch {
            all_complete = false;
        } else {
            // Rule 1: ado-merged-pr-approved
            {
                let (cov, listing_complete, prs_slice): (Coverage, bool, &[ObservedPullRequest]) =
                    match &obs.prs {
                        Ok(list) => (Coverage::complete(), true, list.as_slice()),
                        Err(err) => (
                            note_source_error(err, &mut health_issues, &mut all_complete),
                            false,
                            &[],
                        ),
                    };
                let (res, eval, fitted_judged) = pr_approval::check_result(
                    &claim.workspace_id,
                    &repo.repository_id,
                    &repo.full_name(),
                    production_branch.clone(),
                    listing_complete,
                    prs_slice,
                    &settings.pr_approval,
                    cov,
                    Some(obs.window_from),
                    started_at,
                    finished_at,
                );
                let judged_val =
                    serde_json::to_value(&fitted_judged).expect("JudgedRepoPrs serializes");
                if let (Ok(observed_prs), Some(branch)) = (&obs.prs, production_branch.as_deref()) {
                    for observed_pr in observed_prs {
                        let pr_id = observed_pr.pull_request.pull_request_id;
                        let created_by_id = observed_pr
                            .pull_request
                            .created_by
                            .as_ref()
                            .map(|c| c.id.trim())
                            .filter(|v| !v.is_empty())
                            .map(str::to_owned);
                        let created_by_unique_name = observed_pr
                            .pull_request
                            .created_by
                            .as_ref()
                            .and_then(|c| c.unique_name.as_deref())
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(str::to_owned);
                        match observed_pr_authors.entry((repo.repository_id.clone(), pr_id)) {
                            Entry::Occupied(mut entry) => {
                                let existing = entry.get_mut();
                                if created_by_id.is_some() {
                                    existing.created_by_id = created_by_id;
                                }
                                if created_by_unique_name.is_some() {
                                    existing.created_by_unique_name = created_by_unique_name;
                                }
                            }
                            Entry::Vacant(entry) => {
                                entry.insert(ObservedPrAuthor {
                                    created_by_id,
                                    created_by_unique_name,
                                });
                            }
                        }
                    }
                    // 325-59: Advance per-repo checkpoint ONLY after a complete PR listing AND
                    // when emergency settings are configured so unjudgeable PRs are neither
                    // skipped nor copied unboundedly into `azure_devops_open_emergency_prs`.
                    if emergency_label_set && retro_days_set {
                        store::advance_pr_checkpoint(
                            &mut tx,
                            &claim.workspace_id,
                            &repo.repository_id,
                            branch,
                            started_at,
                        )
                        .await?;
                        let verdict_by_id: BTreeMap<i64, pr_approval::PrVerdict> = eval
                            .receipts
                            .iter()
                            .map(|r| (r.pull_request_id, r.verdict))
                            .collect();
                        for observed_pr in observed_prs {
                            let pr_id = observed_pr.pull_request.pull_request_id;
                            if verdict_by_id
                                .get(&pr_id)
                                .is_some_and(|v| v.should_retain_open_emergency())
                            {
                                store::save_open_emergency_pr(
                                    &mut tx,
                                    &claim.workspace_id,
                                    &repo.repository_id,
                                    observed_pr,
                                )
                                .await?;
                            } else {
                                store::delete_open_emergency_pr(
                                    &mut tx,
                                    &claim.workspace_id,
                                    &repo.repository_id,
                                    pr_id,
                                )
                                .await?;
                            }
                        }
                    }
                }
                pr_receipts.extend(eval.receipts);
                let res = attach_permission_observation(
                    res,
                    obs.prs.as_ref().err(),
                    &repo_target.name,
                    finished_at,
                );
                check_results.push((res, judged_val));
            }

            // Rule 2: ado-min-reviewers-policy & Rule 3: ado-creator-vote-not-counted
            {
                let (cov, policies_complete, policies): (Coverage, bool, &[PolicyConfiguration]) =
                    match &obs.min_reviewer_policies {
                        Ok(list) => (Coverage::complete(), true, list.as_slice()),
                        Err(err) => (
                            note_source_error(err, &mut health_issues, &mut all_complete),
                            false,
                            &[],
                        ),
                    };
                let judged_min = JudgedMinReviewers::from_policies(
                    production_branch.clone(),
                    policies_complete,
                    policies,
                );
                let judged_min_val =
                    serde_json::to_value(&judged_min).expect("JudgedMinReviewers serializes");
                let res_min = attach_permission_observation(
                    rules::min_reviewers_check(
                        repo_target.clone(),
                        &judged_min,
                        &settings.min_reviewers,
                        cov.clone(),
                        started_at,
                        finished_at,
                    ),
                    obs.min_reviewer_policies.as_ref().err(),
                    &repo_target.name,
                    finished_at,
                );
                check_results.push((res_min, judged_min_val));

                let judged_creator = JudgedCreatorVote::from_policies(
                    production_branch,
                    policies_complete,
                    policies,
                );
                let judged_creator_val =
                    serde_json::to_value(&judged_creator).expect("JudgedCreatorVote serializes");
                let res_creator = attach_permission_observation(
                    rules::creator_vote_check(
                        repo_target.clone(),
                        &judged_creator,
                        cov,
                        started_at,
                        finished_at,
                    ),
                    obs.min_reviewer_policies.as_ref().err(),
                    &repo_target.name,
                    finished_at,
                );
                check_results.push((res_creator, judged_creator_val));
            }
        }

        // Rules 9, 10, 11: Advanced Security
        let (enablement_cov, read_status, enablement_opt) = match &obs.advsec_enablement {
            Ok(e) => (Coverage::complete(), AdvSecReadStatus::Read, Some(e)),
            Err(SourceError::AdvSecNotEnabled) => (
                Coverage::interrupted(false, CoverageReason::OutOfLicence),
                AdvSecReadStatus::OutOfLicence,
                None,
            ),
            Err(err) => (
                note_source_error(err, &mut health_issues, &mut all_complete),
                AdvSecReadStatus::Unreadable,
                None,
            ),
        };

        // Rule 9: ado-advsec-scanning-enabled
        {
            let judged = match enablement_opt {
                Some(e) => JudgedAdvSecEnablement::from_enablement(e),
                None => JudgedAdvSecEnablement::unavailable(read_status),
            };
            let judged_val =
                serde_json::to_value(&judged).expect("JudgedAdvSecEnablement serializes");
            let res = attach_permission_observation(
                rules::advsec_scanning_check(
                    repo_target.clone(),
                    &judged,
                    &settings.advsec_scanning,
                    enablement_cov.clone(),
                    started_at,
                    finished_at,
                ),
                obs.advsec_enablement.as_ref().err(),
                &repo_target.name,
                finished_at,
            );
            check_results.push((res, judged_val));
        }

        // Rule 10: ado-advsec-critical-high-within-sla
        {
            let mut cov = enablement_cov.clone();
            let mut listing_complete = true;
            let mut critical_alerts = Vec::new();
            let mut high_alerts = Vec::new();
            for res in [&obs.advsec_dep_alerts, &obs.advsec_code_alerts]
                .into_iter()
                .flatten()
            {
                match res {
                    Ok(alerts) => {
                        for alert in alerts {
                            match alert.severity.as_str() {
                                "critical" => critical_alerts.push(alert.clone()),
                                "high" => high_alerts.push(alert.clone()),
                                _ => {}
                            }
                        }
                    }
                    Err(err) => {
                        listing_complete = false;
                        let (_, reason) = coverage_for_error(err);
                        if reason != CoverageReason::OutOfLicence {
                            health_issues.push(reason);
                            all_complete = false;
                        }
                        cov = cov.and(false, reason);
                    }
                }
            }
            let judged = JudgedAdvSecVulns {
                read_status,
                code_security_enabled: enablement_opt.and_then(|e| e.code_security_enabled),
                listing_complete,
                critical: AlertGroupSummary::from_alerts(&critical_alerts),
                high: AlertGroupSummary::from_alerts(&high_alerts),
            };
            let judged_val = serde_json::to_value(&judged).expect("JudgedAdvSecVulns serializes");
            let perm_err = obs
                .advsec_enablement
                .as_ref()
                .err()
                .or_else(|| {
                    obs.advsec_dep_alerts
                        .as_ref()
                        .and_then(|r| r.as_ref().err())
                })
                .or_else(|| {
                    obs.advsec_code_alerts
                        .as_ref()
                        .and_then(|r| r.as_ref().err())
                });
            let res = attach_permission_observation(
                rules::advsec_vulns_check(
                    &claim.workspace_id,
                    repo_target.clone(),
                    &judged,
                    &critical_alerts,
                    &high_alerts,
                    &settings.advsec_vulns,
                    cov,
                    started_at,
                    finished_at,
                ),
                perm_err,
                &repo_target.name,
                finished_at,
            );
            check_results.push((res, judged_val));
        }

        // Rule 11: ado-advsec-secret-alerts-resolved
        {
            let mut cov = enablement_cov;
            let mut listing_complete = true;
            let mut secret_alerts = Vec::new();
            if let Some(res) = &obs.advsec_secret_alerts {
                match res {
                    Ok(alerts) => {
                        secret_alerts = alerts.clone();
                    }
                    Err(err) => {
                        listing_complete = false;
                        let (_, reason) = coverage_for_error(err);
                        if reason != CoverageReason::OutOfLicence {
                            health_issues.push(reason);
                            all_complete = false;
                        }
                        cov = cov.and(false, reason);
                    }
                }
            }
            let judged = JudgedAdvSecSecrets {
                read_status,
                secret_protection_enabled: enablement_opt.and_then(|e| e.secret_protection_enabled),
                listing_complete,
                secrets: AlertGroupSummary::from_alerts(&secret_alerts),
            };
            let judged_val = serde_json::to_value(&judged).expect("JudgedAdvSecSecrets serializes");
            let perm_err = obs.advsec_enablement.as_ref().err().or_else(|| {
                obs.advsec_secret_alerts
                    .as_ref()
                    .and_then(|r| r.as_ref().err())
            });
            let res = attach_permission_observation(
                rules::advsec_secrets_check(
                    &claim.workspace_id,
                    repo_target.clone(),
                    &judged,
                    &secret_alerts,
                    &settings.advsec_secrets,
                    cov,
                    started_at,
                    finished_at,
                ),
                perm_err,
                &repo_target.name,
                finished_at,
            );
            check_results.push((res, judged_val));
        }
    }

    let mut summaries = Vec::with_capacity(check_results.len());
    let mut receipt_entries = Vec::with_capacity(check_results.len());
    for (result, judged_val) in &check_results {
        let check_id = contract_store::record(&mut tx, &claim.workspace_id, result).await?;
        let collection = result.collection();
        summaries.push(RunCheckSummary {
            check_id,
            rule_id: collection.rule.id.to_owned(),
            target_id: collection.target.id.clone(),
            target_name: collection.target.name.clone(),
            outcome: result.outcome().as_str().to_owned(),
            coverage: collection.coverage.state().as_str().to_owned(),
        });
        push_receipt_entry(&mut receipt_entries, result, judged_val.clone());
    }

    // Canonical evidence-retention lock order (`audit::evidence_retention::engine`): persist
    // `people_records` tables (`PR.4` `azure_devops_identities`, then `PR.5`
    // `azure_devops_pr_authors`, each sorted in ascending `COLLATE "C"` primary-key order) AFTER
    // all `checks` (`L3(S, CR)`) writes and BEFORE `access_events` (`L3(S, AL)`).
    {
        let mut known_identities: Vec<KnownIdentityInput<'_>> = Vec::new();
        if let Ok(ref listing) = observed.user_entitlements {
            for user in &listing.users {
                known_identities.push(KnownIdentityInput {
                    identity_id: Some(user.id.as_str()),
                    principal_name: user.principal_name.as_deref(),
                    mail_address: user.mail_address.as_deref(),
                });
            }
        }
        if let Ok(ref exp) = observed.collection_admins {
            for member in &exp.members {
                known_identities.push(KnownIdentityInput {
                    identity_id: member
                        .origin_id
                        .as_deref()
                        .or(member.application_id.as_deref()),
                    principal_name: member.principal_name.as_deref(),
                    mail_address: member.mail_address.as_deref(),
                });
            }
        }
        for obs in observed.repo_observations.values() {
            if let Ok(ref prs) = obs.prs {
                for observed_pr in prs {
                    let pr = &observed_pr.pull_request;
                    if let Some(ref creator) = pr.created_by {
                        known_identities.push(KnownIdentityInput {
                            identity_id: Some(creator.id.as_str()),
                            principal_name: creator.unique_name.as_deref(),
                            mail_address: None,
                        });
                    }
                    if let Some(ref closer) = pr.closed_by {
                        known_identities.push(KnownIdentityInput {
                            identity_id: Some(closer.id.as_str()),
                            principal_name: closer.unique_name.as_deref(),
                            mail_address: None,
                        });
                    }
                    if let Some(ref reviewers) = pr.reviewers {
                        for reviewer in reviewers {
                            if !reviewer.is_container.unwrap_or(false) {
                                known_identities.push(KnownIdentityInput {
                                    identity_id: reviewer.id.as_deref(),
                                    principal_name: reviewer.unique_name.as_deref(),
                                    mail_address: None,
                                });
                            }
                        }
                    }
                }
            }
        }
        if !known_identities.is_empty() {
            store::record_known_identities(&mut tx, &claim.workspace_id, &known_identities).await?;
        }
        if !observed_pr_authors.is_empty() {
            store::record_pr_authors(&mut tx, &claim.workspace_id, &observed_pr_authors).await?;
        }
    }

    let receipt = Receipt {
        organization: stored.organization.clone(),
        started_at,
        finished_at,
        pr_receipts,
        entries: receipt_entries,
    };

    store::record_run(
        &mut tx,
        &claim.workspace_id,
        store::NewRun {
            organization: &stored.organization,
            trigger,
            requested_by,
            started_at,
            finished_at,
            complete: all_complete,
            failure: run_failure,
            checks: &summaries,
            receipt: &receipt,
        },
    )
    .await?;

    health::record_change(
        &mut tx,
        &claim.workspace_id,
        Provider::AzureDevops,
        rules::run_health(run_failure, all_complete, &health_issues),
    )
    .await?;

    if let Some(member_id) = requested_by {
        store::record_activity(
            &mut tx,
            &claim.workspace_id,
            member_id,
            store::EVENT_COLLECTED,
        )
        .await?;
    }

    store::release_lease(&mut tx, claim).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn run_logged(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    trigger: Trigger,
    requested_by: Option<&str>,
) {
    match run(pool, config, claim, trigger, requested_by).await {
        Ok(()) => {
            info!(
                workspace_id = %claim.workspace_id,
                trigger = trigger.as_str(),
                "azure devops collection run finished"
            );
        }
        Err(RunError::Failure(failure)) => {
            warn!(
                workspace_id = %claim.workspace_id,
                trigger = trigger.as_str(),
                failure = failure.as_str(),
                "azure devops collection run failed"
            );
        }
        Err(RunError::Store(err)) => {
            error!(
                workspace_id = %claim.workspace_id,
                error = %err,
                "azure devops check storage failed"
            );
            if let Ok(mut conn) = pool.acquire().await {
                let _ = store::release_lease(&mut conn, claim).await;
            }
        }
        Err(RunError::Database(err)) => {
            error!(
                workspace_id = %claim.workspace_id,
                error = %err,
                "azure devops database error during collection run"
            );
            if let Ok(mut conn) = pool.acquire().await {
                let _ = store::release_lease(&mut conn, claim).await;
            }
        }
    }
}

/// Background scheduler polling for due Azure DevOps runs for `config.workspace()` every
/// `POLL_INTERVAL`.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        ticker.tick().await;
        let claim = match pool.begin().await {
            Ok(mut tx) => match store::claim_due(&mut tx, config.workspace()).await {
                Ok(Some(claim)) => match tx.commit().await {
                    Ok(()) => Some(claim),
                    Err(err) => {
                        error!(error = %err, "azure devops scheduler failed to commit claim");
                        continue;
                    }
                },
                Ok(None) => None,
                Err(err) => {
                    error!(error = %err, "azure devops scheduler failed to claim due run");
                    continue;
                }
            },
            Err(err) => {
                error!(error = %err, "azure devops scheduler could not begin DB transaction");
                continue;
            }
        };
        if let Some(claim) = claim {
            run_logged(&pool, &config, &claim, Trigger::Scheduled, None).await;
        }
    }
}
