//! Azure DevOps Services connector: credential sealing (`TokenSeal`), scheduled and manual
//! collection across all 11 critical rules (IAN-216), repository scope discovery, and workspace
//! coverage reporting.

pub mod auth;
pub mod client;
pub mod constants;
pub mod routes;
pub mod rules;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, fmt, io, sync::Arc};

use chrono::{DateTime, Duration, Utc};
use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use tracing::{error, info, warn};
use utoipa::ToSchema;

use self::{
    auth::{AuthError, Credentials, SecretMaterial},
    client::{
        AdoClient, AdvSecAlert, AdvSecAlertType, AdvSecEnablement, AuditLogSample,
        CollectionAdminExpansion, Hosts, PolicyConfiguration, Project, PullRequest, Repository,
        SourceError, UserEntitlementsListing, parse_base_url,
    },
    constants::{AUDIT_RETENTION_DAYS, MIN_APPROVAL_COUNT_POLICY_TYPE_ID},
    rules::{
        AdvSecReadStatus, JudgedAdvSecAlert, JudgedAdvSecEnablement, JudgedAdvSecSecrets,
        JudgedAdvSecVulns, JudgedAuditing, JudgedCollectionAdmins, JudgedCreatorVote,
        JudgedMinReviewers, JudgedProjectVisibility, Receipt, ReceiptCheckEntry, RunCheckSummary,
        RunSettings,
        pr_approval::{self, JudgedRepoPrs, ObservedPullRequest, RetrospectiveApproval},
    },
    store::{Claim, RepositoryDecision, StoredConnection, StoredRepository},
};
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, Observation, Outcome, Provider, Target, health,
        schedule::POLL_INTERVAL,
        store::{self as contract_store, StoreError},
    },
    connector_inventory, hr_roster,
    server_secret::{self, EncryptionSecret, Purpose},
};

/// AES-256-GCM key derived from the server encryption secret for sealing Azure DevOps
/// credentials at rest. Its bytes never leave this value or print.
pub struct TokenSeal(LessSafeKey);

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
    pub fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::AzureDevopsCredential))
    }

    pub fn load() -> io::Result<Option<Arc<Self>>> {
        Ok(server_secret::configure()?.map(|secret| Arc::new(Self::new(&secret))))
    }

    pub fn seal(
        &self,
        workspace: &str,
        organization: &str,
        secret: &SecretMaterial,
    ) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, organization), secret.as_bytes()).ok()
    }

    pub fn open(
        &self,
        workspace: &str,
        organization: &str,
        sealed: &[u8],
    ) -> Option<SecretMaterial> {
        server_secret::open(
            &self.0,
            &aad(workspace, organization),
            sealed,
            SecretMaterial::from_opened,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_seal() -> Arc<Self> {
        Arc::new(Self::new(&EncryptionSecret::from_bytes(&[7u8; 32])))
    }
}

/// Configured Azure DevOps scopes reported to the workspace connector coverage view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfiguredScopes {
    pub org_scope: String,
    pub project_scopes: Vec<String>,
    pub repo_scopes: Vec<String>,
    pub interval_hours: Option<i32>,
}

pub async fn configured_scopes(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<ConfiguredScopes>, sqlx::Error> {
    store::configured_scopes(conn, workspace).await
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

/// All raw HTTP observations captured during one Azure DevOps collection run (no DB tx open).
struct ObservedRun {
    projects: Result<Vec<Project>, SourceError>,
    discovered_repos: Result<Vec<Repository>, SourceError>,
    auditing: Result<AuditLogSample, SourceError>,
    audit_read_perm: Option<bool>,
    collection_admins: Result<CollectionAdminExpansion, SourceError>,
    user_entitlements: Result<UserEntitlementsListing, SourceError>,
    repo_observations: BTreeMap<String, RepoObservation>,
}

struct RepoObservation {
    prs: Result<Vec<ObservedPullRequest>, SourceError>,
    policy_type_verified: Option<bool>,
    min_reviewer_policies: Result<Vec<PolicyConfiguration>, SourceError>,
    advsec_enablement: Result<AdvSecEnablement, SourceError>,
    advsec_dep_alerts: Option<Result<Vec<AdvSecAlert>, SourceError>>,
    advsec_code_alerts: Option<Result<Vec<AdvSecAlert>, SourceError>>,
    advsec_secret_alerts: Option<Result<Vec<AdvSecAlert>, SourceError>>,
}

/// Checks whether a PR already has a qualifying independent non-container approval and no `-10`.
fn pr_needs_labels(pr: &PullRequest) -> bool {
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
            && rev
                .id
                .as_deref()
                .is_some_and(|id| !id.trim().eq_ignore_ascii_case(creator.id.trim()))
        {
            has_approval = true;
        }
    }
    !has_approval
}

async fn observe(
    client: &AdoClient,
    stored_repos: &[StoredRepository],
    retro_map: &BTreeMap<(String, i64), RetrospectiveApproval>,
    window_from: DateTime<Utc>,
    as_of: DateTime<Utc>,
) -> ObservedRun {
    let projects = client.projects().await;

    let mut discovered_repos: Result<Vec<Repository>, SourceError> =
        Err(SourceError::Unavailable {
            detail: "projects listing failed before repositories could be discovered".to_owned(),
        });
    let mut project_enablements: BTreeMap<String, AdvSecEnablement> = BTreeMap::new();
    let mut project_enablement_errors: BTreeMap<String, SourceError> = BTreeMap::new();

    if let Ok(ref project_list) = projects {
        let mut all_repos = Vec::new();
        let mut repo_err: Option<SourceError> = None;
        for project in project_list {
            match client.repositories(&project.id, &project.name).await {
                Ok(mut repos) => all_repos.append(&mut repos),
                Err(err) => {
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
        .unwrap_or(window_from);
    let auditing = client.audit_log_sample(audit_start, as_of).await;
    let audit_read_perm = match &auditing {
        Ok(sample) if sample.entry_count > 0 || sample.has_more => Some(true),
        _ => client.audit_log_read_permission().await.ok().flatten(),
    };

    let collection_admins = client.expand_collection_admins().await;
    let user_entitlements = client.user_entitlements().await;

    // Build effective selected repositories list (using updated project/name if discovered).
    let discovered_by_id: BTreeMap<String, &Repository> = discovered_repos
        .as_ref()
        .map(|list| list.iter().map(|r| (r.id.clone(), r)).collect())
        .unwrap_or_default();

    let mut repo_observations = BTreeMap::new();
    let mut verified_policy_types_by_project: BTreeMap<String, Option<bool>> = BTreeMap::new();

    for repo in stored_repos
        .iter()
        .filter(|r| r.parsed_decision() == Some(RepositoryDecision::Selected))
    {
        let (project_name, repo_name) = match discovered_by_id.get(&repo.repository_id) {
            Some(fresh) => (fresh.project_name.clone(), fresh.name.clone()),
            None => (repo.project_name.clone(), repo.name.clone()),
        };
        let _ = repo_name;
        let production_branch = repo.effective_production_branch();

        let (prs, policy_type_verified, min_reviewer_policies) = match production_branch.as_deref()
        {
            Some(target_ref) => {
                let raw_prs = client
                    .completed_pull_requests(
                        &project_name,
                        &repo.repository_id,
                        target_ref,
                        window_from,
                        as_of,
                    )
                    .await;
                let prs = match raw_prs {
                    Ok(list) => {
                        let mut observed = Vec::with_capacity(list.len());
                        for mut pr in list {
                            if pr.completion_options.is_none()
                                && let Ok(detail) = client
                                    .pull_request_detail(
                                        &project_name,
                                        &repo.repository_id,
                                        pr.pull_request_id,
                                    )
                                    .await
                            {
                                pr.completion_options = detail.completion_options;
                                if pr.closed_by.is_none() {
                                    pr.closed_by = detail.closed_by;
                                }
                            }
                            let labels = if pr_needs_labels(&pr) {
                                client
                                    .pull_request_labels(
                                        &project_name,
                                        &repo.repository_id,
                                        pr.pull_request_id,
                                    )
                                    .await
                                    .ok()
                            } else {
                                Some(Vec::new())
                            };
                            let retro = retro_map
                                .get(&(repo.repository_id.clone(), pr.pull_request_id))
                                .cloned();
                            observed.push(ObservedPullRequest {
                                pull_request: pr,
                                labels,
                                retrospective_approval: retro,
                            });
                        }
                        Ok(observed)
                    }
                    Err(err) => Err(err),
                };

                let pt_verified =
                    if let Some(&cached) = verified_policy_types_by_project.get(&project_name) {
                        cached
                    } else {
                        let verified = client.policy_types(&project_name).await.ok().map(|types| {
                            types.iter().any(|t| {
                                t.id.eq_ignore_ascii_case(MIN_APPROVAL_COUNT_POLICY_TYPE_ID)
                            })
                        });
                        verified_policy_types_by_project.insert(project_name.clone(), verified);
                        verified
                    };

                let policies = client
                    .min_reviewer_policies(&project_name, &repo.repository_id, target_ref)
                    .await;
                (prs, pt_verified, policies)
            }
            None => (Ok(Vec::new()), None, Ok(Vec::new())),
        };

        // Fetch project-level AdvSec enablement once per project; fallback to per-repo enablement.
        if !project_enablement_errors.contains_key(&project_name)
            && !project_enablements.contains_key(&repo.repository_id)
        {
            match client.project_advsec_enablement(&project_name).await {
                Ok(list) => {
                    for item in list {
                        if let Some(ref rid) = item.repository_id {
                            project_enablements.insert(rid.clone(), item);
                        }
                    }
                }
                Err(err) => {
                    project_enablement_errors.insert(project_name.clone(), err);
                }
            }
        }

        let advsec_enablement = if let Some(found) = project_enablements.get(&repo.repository_id) {
            Ok(found.clone())
        } else {
            match client
                .repo_advsec_enablement(&project_name, &repo.repository_id)
                .await
            {
                Ok(e) => Ok(e),
                Err(err) => Err(project_enablement_errors
                    .get(&project_name)
                    .cloned()
                    .unwrap_or(err)),
            }
        };

        let (advsec_dep_alerts, advsec_code_alerts) = match &advsec_enablement {
            Ok(e) if e.code_security_enabled == Some(true) => (
                Some(
                    client
                        .advsec_alerts(
                            &project_name,
                            &repo.repository_id,
                            AdvSecAlertType::Dependency,
                        )
                        .await,
                ),
                Some(
                    client
                        .advsec_alerts(&project_name, &repo.repository_id, AdvSecAlertType::Code)
                        .await,
                ),
            ),
            _ => (None, None),
        };

        let advsec_secret_alerts = match &advsec_enablement {
            Ok(e) if e.secret_protection_enabled == Some(true) => Some(
                client
                    .advsec_alerts(&project_name, &repo.repository_id, AdvSecAlertType::Secret)
                    .await,
            ),
            _ => None,
        };

        repo_observations.insert(
            repo.repository_id.clone(),
            RepoObservation {
                prs,
                policy_type_verified,
                min_reviewer_policies,
                advsec_enablement,
                advsec_dep_alerts,
                advsec_code_alerts,
                advsec_secret_alerts,
            },
        );
    }

    ObservedRun {
        projects,
        discovered_repos,
        auditing,
        audit_read_perm,
        collection_admins,
        user_entitlements,
        repo_observations,
    }
}

fn build_credentials(stored: &StoredConnection, seal: &TokenSeal) -> Result<Credentials, Failure> {
    let auth_kind = stored
        .parsed_auth_kind()
        .ok_or(Failure::CredentialUnreadable)?;
    let secret = if auth_kind.requires_secret() {
        let sealed = stored
            .sealed_secret
            .as_deref()
            .ok_or(Failure::CredentialUnreadable)?;
        Some(
            seal.open(&stored.workspace_id, &stored.organization, sealed)
                .ok_or(Failure::CredentialUnreadable)?,
        )
    } else {
        None
    };
    let token_endpoint_url = stored
        .token_endpoint_url
        .as_deref()
        .and_then(|raw| parse_base_url(raw, true));
    Ok(Credentials {
        auth_kind,
        tenant_id: stored.tenant_id.clone(),
        client_id: stored.client_id.clone(),
        secret,
        token_endpoint_url,
    })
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
    if !store::still_connected(&mut tx, &claim.workspace_id, claim.claim_fence).await? {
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
    }
    *all_complete = false;
    cov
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
    if let Some(SourceError::MissingPermission { scope, detail }) = err {
        return result.undecided(vec![Observation {
            key: "missing-permission".to_owned(),
            label: format!("Missing permission: {scope}"),
            detail: detail.clone(),
            source: format!("{}, {target_name}", rules::SOURCE_NAME),
            observed_at,
        }]);
    }
    result
}

/// Executes one Azure DevOps collection run for `claim`, records every check through the shared
/// connector contract, stores the replayable receipt, updates health, and releases the lease.
pub async fn run(
    pool: &PgPool,
    seal: &TokenSeal,
    claim: &Claim,
    trigger: Trigger,
    requested_by: Option<&str>,
) -> Result<(), RunError> {
    let started_at = Utc::now();

    // 1. Read workspace configuration and settings without holding a transaction across HTTP.
    let (stored, stored_repos, retro_map, settings, hr, previous_finished) = {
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
        let settings = RunSettings::resolve(&mut conn, &claim.workspace_id).await?;
        let hr = hr_roster::latest(&mut conn, &claim.workspace_id).await?;
        let prev = store::latest_run(&mut conn, &claim.workspace_id)
            .await?
            .map(|r| r.finished_at);
        (stored, repos, retro, settings, hr, prev)
    };

    let credentials = match build_credentials(&stored, seal) {
        Ok(creds) => creds,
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

    let hosts = match stored
        .api_base_url
        .as_deref()
        .and_then(|raw| parse_base_url(raw, true))
    {
        Some(url) => Hosts::from_single_base(url),
        None => Hosts::production(),
    };

    let client = match AdoClient::connect(hosts, stored.organization.clone(), &credentials).await {
        Ok(client) => client,
        Err(err) => {
            let failure = match err {
                AuthError::Unreadable => Failure::CredentialUnreadable,
                AuthError::Refused => Failure::CredentialRefused,
                AuthError::Unavailable => Failure::Unavailable,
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
    };

    let window_from = previous_finished.unwrap_or_else(|| {
        started_at
            .checked_sub_signed(Duration::days(i64::from(AUDIT_RETENTION_DAYS)))
            .unwrap_or(started_at)
    });

    // 2. Collect from Azure DevOps with NO DB transaction open.
    let observed = observe(&client, &stored_repos, &retro_map, window_from, started_at).await;

    // Detect connection-level authentication / rate-limit failure on the initial org probe.
    if let Err(SourceError::Authentication) = &observed.projects {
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
    if let Err(SourceError::RateLimited { .. }) = &observed.projects {
        return record_failed_run(
            pool,
            claim,
            &stored.organization,
            trigger,
            requested_by,
            started_at,
            Failure::RateLimited,
        )
        .await;
    }

    let finished_at = Utc::now().max(started_at);

    // 3. Persist atomically only if still connected under the same claim_fence.
    let mut tx = pool.begin().await?;
    if !store::still_connected(&mut tx, &claim.workspace_id, claim.claim_fence).await?
        || connector_inventory::disconnected_held(
            &mut tx,
            &claim.workspace_id,
            Provider::AzureDevops,
        )
        .await?
    {
        store::release_lease(&mut tx, claim).await?;
        tx.commit().await?;
        return Ok(());
    }

    let repos_listing_complete = if let Ok(ref discovered) = observed.discovered_repos {
        store::record_discovered_repositories(&mut tx, &claim.workspace_id, discovered).await?;
        true
    } else {
        false
    };
    let current_repos = store::list_repositories(&mut tx, &claim.workspace_id).await?;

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
        let judged = store::repo_coverage_judged(&current_repos, repos_listing_complete);
        let judged_val = serde_json::to_value(&judged).expect("JudgedRepoCoverage serializes");
        let res = attach_permission_observation(
            rules::repos_covered_check(
                &claim.workspace_id,
                org_target.clone(),
                &judged,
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
        let (cov, judged) = match &observed.auditing {
            Ok(sample) => (
                Coverage::complete(),
                JudgedAuditing {
                    audit_log_read: true,
                    entry_count: sample.entry_count,
                    has_more: sample.has_more,
                    read_permission: observed.audit_read_perm,
                    auditing_policy_confirmed: stored.auditing_policy_confirmed.clone(),
                    api_note: None,
                },
            ),
            Err(err) => {
                let (_, note) = rules::coverage_from_source_error(err);
                let cov = note_source_error(err, &mut health_issues, &mut all_complete);
                (
                    cov,
                    JudgedAuditing {
                        audit_log_read: false,
                        entry_count: 0,
                        has_more: false,
                        read_permission: observed.audit_read_perm,
                        auditing_policy_confirmed: stored.auditing_policy_confirmed.clone(),
                        api_note: Some(note),
                    },
                )
            }
        };
        let judged_val = serde_json::to_value(&judged).expect("JudgedAuditing serializes");
        let res = attach_permission_observation(
            rules::auditing_check(org_target.clone(), &judged, cov, started_at, finished_at),
            observed.auditing.as_ref().err(),
            &org_target.name,
            finished_at,
        );
        check_results.push((res, judged_val));
    }

    // Rule 5: ado-collection-admins-approved (org)
    {
        let (cov, judged) = match &observed.collection_admins {
            Ok(exp) => (
                Coverage::complete(),
                JudgedCollectionAdmins::from_expansion(exp.clone()),
            ),
            Err(err) => (
                note_source_error(err, &mut health_issues, &mut all_complete),
                JudgedCollectionAdmins {
                    listing_complete: false,
                    pca_found: false,
                    members: Vec::new(),
                    unexpanded_groups: Vec::new(),
                    unresolved_members: Vec::new(),
                },
            ),
        };
        let judged_val = serde_json::to_value(&judged).expect("JudgedCollectionAdmins serializes");
        let res = attach_permission_observation(
            rules::collection_admins_check(
                &claim.workspace_id,
                org_target.clone(),
                &judged,
                &settings.collection_admins,
                cov,
                started_at,
                finished_at,
            ),
            observed.collection_admins.as_ref().err(),
            &org_target.name,
            finished_at,
        );
        check_results.push((res, judged_val));
    }

    // Rule 6: ado-users-linked-to-current-people (org)
    {
        let (cov, judged) = match &observed.user_entitlements {
            Ok(listing) => (
                Coverage::complete(),
                rules::build_judged_users_linked(
                    true,
                    listing.total_count,
                    &listing.users,
                    hr.as_ref(),
                ),
            ),
            Err(err) => (
                note_source_error(err, &mut health_issues, &mut all_complete),
                rules::build_judged_users_linked(false, None, &[], hr.as_ref()),
            ),
        };
        let judged_val = serde_json::to_value(&judged).expect("JudgedUsersLinked serializes");
        let res = attach_permission_observation(
            rules::users_linked_check(
                &claim.workspace_id,
                org_target.clone(),
                &judged,
                &settings.users_linked,
                cov,
                started_at,
                finished_at,
            ),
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

        // Rule 1: ado-merged-pr-approved
        {
            let (cov, listing_complete, prs) = match &obs.prs {
                Ok(list) => (Coverage::complete(), true, list.clone()),
                Err(err) => (
                    note_source_error(err, &mut health_issues, &mut all_complete),
                    false,
                    Vec::new(),
                ),
            };
            let judged = JudgedRepoPrs {
                repository_id: repo.repository_id.clone(),
                repository_name: repo.full_name(),
                production_branch: production_branch.clone(),
                listing_complete,
                prs,
            };
            let judged_val = serde_json::to_value(&judged).expect("JudgedRepoPrs serializes");
            let (res, eval) = pr_approval::check_result(
                &claim.workspace_id,
                &judged,
                &settings.pr_approval,
                cov,
                Some(window_from),
                started_at,
                finished_at,
            );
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
            let (cov, policies_complete, policies) = match &obs.min_reviewer_policies {
                Ok(list) => (Coverage::complete(), true, list.clone()),
                Err(err) => (
                    note_source_error(err, &mut health_issues, &mut all_complete),
                    false,
                    Vec::new(),
                ),
            };
            let judged_min = JudgedMinReviewers {
                production_branch: production_branch.clone(),
                policy_type_verified: obs.policy_type_verified,
                policies_complete,
                policies: policies.clone(),
            };
            let judged_min_val =
                serde_json::to_value(&judged_min).expect("JudgedMinReviewers serializes");
            let res_min = attach_permission_observation(
                rules::min_reviewers_check(
                    &claim.workspace_id,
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

            let judged_creator = JudgedCreatorVote {
                production_branch,
                policies_complete,
                policies,
            };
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
                                "critical" => {
                                    critical_alerts.push(JudgedAdvSecAlert::from(alert));
                                }
                                "high" => high_alerts.push(JudgedAdvSecAlert::from(alert)),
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
                critical_alerts,
                high_alerts,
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
                        secret_alerts = alerts.iter().map(JudgedAdvSecAlert::from).collect();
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
                secret_alerts,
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
            failure: None,
            checks: &summaries,
            receipt: &receipt,
        },
    )
    .await?;

    health::record_change(
        &mut tx,
        &claim.workspace_id,
        Provider::AzureDevops,
        rules::run_health(None, all_complete, &health_issues),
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

pub async fn run_logged(
    pool: &PgPool,
    seal: &TokenSeal,
    claim: &Claim,
    trigger: Trigger,
    requested_by: Option<&str>,
) {
    match run(pool, seal, claim, trigger, requested_by).await {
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

/// Background scheduler polling for due Azure DevOps workspaces every `POLL_INTERVAL`.
pub async fn schedule(pool: PgPool, seal: Arc<TokenSeal>) {
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        ticker.tick().await;
        let claims = match pool.acquire().await {
            Ok(mut conn) => match store::claim_due(&mut conn).await {
                Ok(claims) => claims,
                Err(err) => {
                    error!(error = %err, "azure devops scheduler failed to claim due runs");
                    continue;
                }
            },
            Err(err) => {
                error!(error = %err, "azure devops scheduler could not acquire DB connection");
                continue;
            }
        };
        for claim in claims {
            run_logged(&pool, &seal, &claim, Trigger::Scheduled, None).await;
        }
    }
}
