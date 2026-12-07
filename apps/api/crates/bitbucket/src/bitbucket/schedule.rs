//! Collection runner and background scheduler for Bitbucket Cloud.
//!
//! `observe` performs all read-only Bitbucket Cloud HTTP calls without holding any database
//! connection or transaction. `run_for_workspace` reads the DB snapshot first, calls `observe`,
//! and then opens a fresh transaction (re-verifying the member for manual runs and `claim_fence`
//! for all runs) before recording checks, health, repositories, and the run receipt.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::time::Instant;

use super::{
    RunFailure, TokenSeal, Trigger,
    client::{
        ApiToken, BitbucketClient, CallFailure, RepositoryInfo, SourceError, validate_api_base_url,
    },
    constants::{EVENT_COLLECTED, normalize_id},
    rules::{
        self, EvaluatedRun, ManualEvidenceRecord, PullRequestObserved, RecordedHrRoster,
        RepositoryDecision, RepositoryMergedPrInputs, RetrospectiveApprovalRecord, RuleSettings,
        RunInputs, StoredRepositoryDecision,
    },
    store::{self, NewRun, TestResult},
};
use crate::{
    AppState, access,
    connector_contract::{
        Provider,
        health::{self, HealthChange},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store as contract_store,
    },
    connector_inventory, hr_roster,
};

/// Why a Bitbucket collection run did not record results.
#[derive(Debug, PartialEq, Eq)]
pub enum RunError {
    /// No active connection, disconnected during collection, or replaced during collection.
    NotConnected,
    /// Invalid or refused operator session/role when re-checked in the recording transaction.
    Refused(StatusCode, &'static str),
    /// Database or contract store failure.
    Database,
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

/// Collection time budget: matches the shared scheduler lease.
pub fn budget() -> Duration {
    Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Who started a Bitbucket collection run.
pub enum TriggerContext<'a> {
    Scheduled,
    Manual {
        state: &'a AppState,
        headers: &'a HeaderMap,
        member: &'a access::Member,
    },
}

/// Snapshot of workspace DB state read before calling Bitbucket Cloud.
pub struct ObservationContext {
    pub workspace_id: String,
    pub bb_workspace: String,
    pub stored_repositories: Vec<StoredRepositoryDecision>,
    pub retrospective_approvals: Vec<RetrospectiveApprovalRecord>,
    pub manual_evidence: Vec<ManualEvidenceRecord>,
    pub hr_roster: Option<hr_roster::Recorded>,
    pub settings: RuleSettings,
}

/// Result of one pure Bitbucket Cloud observation pass before DB persistence.
pub struct CollectedRun {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub evaluated: EvaluatedRun,
    pub failure: Option<RunFailure>,
    pub health: HealthChange,
}

/// Runs all read-only Bitbucket Cloud API calls for one workspace and evaluates all 9 rules
/// without touching any database. Safe to call directly from synthetic fixture tests.
pub async fn observe(
    client: &BitbucketClient,
    token: Option<&ApiToken>,
    account_email: Option<&str>,
    context: ObservationContext,
    deadline: Instant,
) -> CollectedRun {
    let started_at = Utc::now();
    let workspace_id = context.workspace_id.clone();
    let settings = context.settings.clone();
    let (inputs, failure) = match token {
        None => {
            let auth_fail = CallFailure::of(SourceError::Authentication);
            let merged_pr_repositories = context
                .stored_repositories
                .iter()
                .filter(|repo| repo.decision == Some(RepositoryDecision::Selected))
                .map(|repo| RepositoryMergedPrInputs {
                    repository_uuid: repo.repository_uuid.clone(),
                    repository_full_name: repo.full_name.clone(),
                    production_branch: repo.production_branch.clone(),
                    listing_failure: Some(auth_fail.clone()),
                    pull_requests: Vec::new(),
                })
                .collect();
            let inputs = RunInputs {
                bb_workspace: context.bb_workspace.clone(),
                bb_workspace_name: context.bb_workspace.clone(),
                repositories: Vec::new(),
                repositories_failure: Some(auth_fail.clone()),
                stored_repositories: context.stored_repositories,
                merged_pr_repositories,
                members: Vec::new(),
                members_failure: Some(auth_fail.clone()),
                workspace_permissions: Vec::new(),
                workspace_permissions_failure: Some(auth_fail.clone()),
                repository_permissions: Vec::new(),
                repository_permissions_failure: Some(auth_fail),
                hr_roster: context.hr_roster.map(RecordedHrRoster::from),
                manual_evidence: context.manual_evidence,
            };
            (inputs, Some(RunFailure::TokenUnreadable))
        }
        Some(token) => collect_with_token(client, token, account_email, context, deadline).await,
    };
    let finished_at = Utc::now().max(started_at);
    let health = rules::health(&inputs, failure);
    let evaluated =
        rules::evaluate_run(&workspace_id, inputs, &settings, started_at, finished_at);
    CollectedRun {
        started_at,
        finished_at,
        evaluated,
        failure,
        health,
    }
}

async fn collect_with_token(
    client: &BitbucketClient,
    token: &ApiToken,
    account_email: Option<&str>,
    context: ObservationContext,
    deadline: Instant,
) -> (RunInputs, Option<RunFailure>) {
    let bb_workspace = context.bb_workspace.clone();

    // 1. Verify workspace metadata (scope: read:workspace:bitbucket).
    let ws_result = client
        .workspace(token, account_email, &bb_workspace, deadline)
        .await;
    if let Err(failure) = &ws_result
        && failure.error == SourceError::Authentication
    {
        let auth_fail = failure.clone();
        let merged_pr_repositories = context
            .stored_repositories
            .iter()
            .filter(|repo| repo.decision == Some(RepositoryDecision::Selected))
            .map(|repo| RepositoryMergedPrInputs {
                repository_uuid: repo.repository_uuid.clone(),
                repository_full_name: repo.full_name.clone(),
                production_branch: repo.production_branch.clone(),
                listing_failure: Some(auth_fail.clone()),
                pull_requests: Vec::new(),
            })
            .collect();
        return (
            RunInputs {
                bb_workspace: bb_workspace.clone(),
                bb_workspace_name: bb_workspace,
                repositories: Vec::new(),
                repositories_failure: Some(auth_fail.clone()),
                stored_repositories: context.stored_repositories,
                merged_pr_repositories,
                members: Vec::new(),
                members_failure: Some(auth_fail.clone()),
                workspace_permissions: Vec::new(),
                workspace_permissions_failure: Some(auth_fail.clone()),
                repository_permissions: Vec::new(),
                repository_permissions_failure: Some(auth_fail),
                hr_roster: context.hr_roster.map(RecordedHrRoster::from),
                manual_evidence: context.manual_evidence,
            },
            Some(RunFailure::TokenRefused),
        );
    }

    let (bb_workspace_name, mut workspace_scope_verified) = match ws_result {
        Ok(info) => (info.name, true),
        Err(_) => (bb_workspace.clone(), false),
    };

    // 2. List all repositories in workspace (scope: read:repository:bitbucket).
    let repos_listing = client
        .repositories(token, account_email, &bb_workspace, deadline)
        .await;
    let repository_scope_verified = repos_listing.failure.is_none();

    let live_by_uuid: BTreeMap<String, &RepositoryInfo> = repos_listing
        .items
        .iter()
        .map(|repo| (normalize_id(&repo.uuid), repo))
        .collect();

    // Index retrospective approvals by (normalized repository_uuid, pull_request_id).
    let retro_by_key: BTreeMap<(String, u64), RetrospectiveApprovalRecord> = context
        .retrospective_approvals
        .into_iter()
        .map(|retro| {
            (
                (normalize_id(&retro.repository_uuid), retro.pull_request_id),
                retro,
            )
        })
        .collect();

    // 3. Collect merged PRs into production branch for each selected repository.
    let mut selected_repos: Vec<&StoredRepositoryDecision> = context
        .stored_repositories
        .iter()
        .filter(|repo| repo.decision == Some(RepositoryDecision::Selected))
        .collect();
    selected_repos.sort_by(|a, b| {
        (a.full_name.as_str(), a.repository_uuid.as_str())
            .cmp(&(b.full_name.as_str(), b.repository_uuid.as_str()))
    });

    let mut merged_pr_repositories = Vec::with_capacity(selected_repos.len());
    for repo in &selected_repos {
        let norm_uuid = normalize_id(&repo.repository_uuid);
        let live = live_by_uuid.get(&norm_uuid).copied();
        let slug = live.map_or(repo.slug.as_str(), |item| item.slug.as_str());
        let full_name = live.map_or(repo.full_name.as_str(), |item| item.full_name.as_str());

        let Some(production_branch) = repo
            .production_branch
            .as_deref()
            .map(str::trim)
            .filter(|branch| !branch.is_empty())
        else {
            merged_pr_repositories.push(RepositoryMergedPrInputs {
                repository_uuid: repo.repository_uuid.clone(),
                repository_full_name: full_name.to_owned(),
                production_branch: None,
                listing_failure: None,
                pull_requests: Vec::new(),
            });
            continue;
        };

        let prs_listing = client
            .merged_pull_requests(token, account_email, &bb_workspace, slug, deadline)
            .await;
        let mut target_prs: Vec<_> = prs_listing
            .items
            .into_iter()
            .filter(|pr| {
                pr.destination_branch
                    .as_deref()
                    .map(str::trim)
                    == Some(production_branch)
            })
            .collect();
        target_prs.sort_by_key(|pr| pr.id);

        let mut pull_requests = Vec::with_capacity(target_prs.len());
        for summary in target_prs {
            let detail = client
                .pull_request_detail(
                    token,
                    account_email,
                    &bb_workspace,
                    slug,
                    summary.id,
                    deadline,
                )
                .await;
            let activity = client
                .pull_request_activity(
                    token,
                    account_email,
                    &bb_workspace,
                    slug,
                    summary.id,
                    deadline,
                )
                .await;
            let retrospective_approval = retro_by_key
                .get(&(norm_uuid.clone(), summary.id))
                .cloned();
            match detail {
                Ok(detail) => {
                    let participants_complete = detail.participants.is_some();
                    pull_requests.push(PullRequestObserved {
                        repository_uuid: repo.repository_uuid.clone(),
                        repository_full_name: full_name.to_owned(),
                        production_branch: production_branch.to_owned(),
                        pull_request_id: summary.id,
                        title_as_read: detail.title,
                        author: detail.author,
                        destination_branch: detail
                            .destination_branch
                            .or(summary.destination_branch),
                        destination_commit: detail.destination_commit,
                        merge_commit: detail.merge_commit,
                        closed_by: detail.closed_by,
                        created_on: detail.created_on,
                        updated_on: detail.updated_on,
                        detail_failure: None,
                        participants_complete,
                        participants: detail.participants.unwrap_or_default(),
                        activity_complete: activity.complete,
                        activity_failure: activity.failure,
                        approvals: activity.approvals,
                        updates: activity.updates,
                        retrospective_approval,
                    });
                }
                Err(failure) => {
                    pull_requests.push(PullRequestObserved {
                        repository_uuid: repo.repository_uuid.clone(),
                        repository_full_name: full_name.to_owned(),
                        production_branch: production_branch.to_owned(),
                        pull_request_id: summary.id,
                        title_as_read: summary.title,
                        author: None,
                        destination_branch: summary.destination_branch,
                        destination_commit: None,
                        merge_commit: None,
                        closed_by: None,
                        created_on: None,
                        updated_on: None,
                        detail_failure: Some(failure),
                        participants_complete: false,
                        participants: Vec::new(),
                        activity_complete: activity.complete,
                        activity_failure: activity.failure,
                        approvals: activity.approvals,
                        updates: activity.updates,
                        retrospective_approval,
                    });
                }
            }
        }

        merged_pr_repositories.push(RepositoryMergedPrInputs {
            repository_uuid: repo.repository_uuid.clone(),
            repository_full_name: full_name.to_owned(),
            production_branch: Some(production_branch.to_owned()),
            listing_failure: prs_listing.failure,
            pull_requests,
        });
    }

    // 4. List workspace members (scope: read:workspace:bitbucket).
    let members_listing = client
        .workspace_members(token, account_email, &bb_workspace, deadline)
        .await;
    if members_listing.failure.is_none() {
        workspace_scope_verified = true;
    }

    // 5. List workspace permissions (scope: read:workspace:bitbucket; admin-gated when enforced).
    let ws_perms_listing = client
        .workspace_permissions(
            token,
            account_email,
            &bb_workspace,
            workspace_scope_verified,
            deadline,
        )
        .await;

    // 6. List effective repository permissions for has_2fa_enabled (scope: read:repository:bitbucket;
    //    requires workspace administrator role on the service account).
    let repo_perms_listing = client
        .repository_permissions(
            token,
            account_email,
            &bb_workspace,
            repository_scope_verified,
            deadline,
        )
        .await;

    let inputs = RunInputs {
        bb_workspace,
        bb_workspace_name,
        repositories: repos_listing.items,
        repositories_failure: repos_listing.failure,
        stored_repositories: context.stored_repositories,
        merged_pr_repositories,
        members: members_listing.items,
        members_failure: members_listing.failure,
        workspace_permissions: ws_perms_listing.items,
        workspace_permissions_failure: ws_perms_listing.failure,
        repository_permissions: repo_perms_listing.items,
        repository_permissions_failure: repo_perms_listing.failure,
        hr_roster: context.hr_roster.map(RecordedHrRoster::from),
        manual_evidence: context.manual_evidence,
    };
    let failure = classify_run_failure(&inputs);
    (inputs, failure)
}

fn classify_run_failure(inputs: &RunInputs) -> Option<RunFailure> {
    let mut saw_auth = false;
    let mut saw_scope = false;
    let mut saw_rate = false;
    let mut saw_unavailable = false;

    let mut visit = |failure: Option<&CallFailure>| {
        if let Some(failure) = failure {
            match failure.error {
                SourceError::Authentication => saw_auth = true,
                SourceError::ScopeDenied => saw_scope = true,
                SourceError::RateLimited => saw_rate = true,
                SourceError::NotFound
                | SourceError::PaginationGap
                | SourceError::Unavailable
                | SourceError::InvalidResponse => saw_unavailable = true,
                // Non-admin 403 on admin-gated endpoints is a documented permission limit that
                // leaves 2FA/admin rules as insufficient_evidence rather than failing auth.
                SourceError::WorkspaceAdminRequired => {}
            }
        }
    };

    visit(inputs.repositories_failure.as_ref());
    visit(inputs.members_failure.as_ref());
    visit(inputs.workspace_permissions_failure.as_ref());
    visit(inputs.repository_permissions_failure.as_ref());
    for repo in &inputs.merged_pr_repositories {
        visit(repo.listing_failure.as_ref());
        for pr in &repo.pull_requests {
            visit(pr.detail_failure.as_ref());
            visit(pr.activity_failure.as_ref());
        }
    }

    if saw_auth {
        Some(RunFailure::TokenRefused)
    } else if saw_scope {
        Some(RunFailure::ScopeDenied)
    } else if saw_rate {
        Some(RunFailure::RateLimited)
    } else if saw_unavailable {
        Some(RunFailure::Unavailable)
    } else {
        None
    }
}

/// Runs one full collection for `workspace_id`, persisting repositories, contract check results,
/// health state, and the run receipt when the connection is still active under the same
/// `claim_fence`.
pub async fn run_for_workspace(
    pool: &PgPool,
    seal: &TokenSeal,
    workspace_id: &str,
    secure_deployment: bool,
    trigger: TriggerContext<'_>,
) -> Result<Vec<TestResult>, RunError> {
    let (stored, context) = {
        let mut conn = pool.acquire().await?;
        let Some(stored) = store::connection(&mut conn, workspace_id, false).await? else {
            return Err(RunError::NotConnected);
        };
        if stored.disconnected_at.is_some() {
            return Err(RunError::NotConnected);
        }
        if connector_inventory::collection_state(&mut conn, workspace_id, Provider::Bitbucket, true)
            .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::NotConnected);
        }
        let stored_repositories =
            store::stored_repository_decisions(&mut conn, workspace_id).await?;
        let retrospective_approvals =
            store::list_retrospective_approvals(&mut conn, workspace_id).await?;
        let manual_evidence = store::latest_manual_evidence(&mut conn, workspace_id).await?;
        let hr_roster = hr_roster::latest(&mut conn, workspace_id).await?;
        let settings = RuleSettings::resolve(&mut conn, workspace_id).await?;
        let bb_workspace = stored.bb_workspace.clone();
        (
            stored,
            ObservationContext {
                workspace_id: workspace_id.to_owned(),
                bb_workspace,
                stored_repositories,
                retrospective_approvals,
                manual_evidence,
                hr_roster,
                settings,
            },
        )
    };

    let origin = validate_api_base_url(Some(&stored.api_base_url), secure_deployment)
        .ok_or(RunError::NotConnected)?;
    let client = BitbucketClient::new(origin).map_err(|_| RunError::Database)?;
    let token = stored
        .sealed_token
        .as_deref()
        .and_then(|sealed| seal.open(workspace_id, &stored.bb_workspace, sealed));
    let deadline = Instant::now() + budget();
    let collected = observe(
        &client,
        token.as_ref(),
        stored.account_email.as_deref(),
        context,
        deadline,
    )
    .await;

    let mut tx = pool.begin().await?;
    let (trigger_kind, requested_by) = match trigger {
        TriggerContext::Scheduled => (Trigger::Scheduled, None),
        TriggerContext::Manual {
            state,
            headers,
            member,
        } => {
            access::require_same_member(&mut tx, state, headers, member)
                .await
                .map_err(|(status, error)| RunError::Refused(status, error.0.error))?;
            (Trigger::Manual, Some(member.member_id.as_str()))
        }
    };

    if !store::still_connected(&mut tx, workspace_id, stored.claim_fence).await?
        || connector_inventory::disconnected_held(&mut tx, workspace_id, Provider::Bitbucket).await?
    {
        return Err(RunError::NotConnected);
    }

    store::sync_repositories(
        &mut tx,
        workspace_id,
        &collected.evaluated.receipt.inputs.repositories,
        collected
            .evaluated
            .receipt
            .inputs
            .repositories_failure
            .is_none(),
    )
    .await?;

    let mut recorded = Vec::with_capacity(collected.evaluated.results.len());
    for result in &collected.evaluated.results {
        let check_id = contract_store::record(&mut tx, workspace_id, result)
            .await
            .map_err(|_| RunError::Database)?;
        recorded.push(TestResult {
            rule_id: result.collection().rule.id.to_owned(),
            check_id,
            target_id: result.collection().target.id.clone(),
            target_name: result.collection().target.name.clone(),
            outcome: result.outcome(),
            description: result.description().to_owned(),
        });
    }

    health::record_change(&mut tx, workspace_id, Provider::Bitbucket, collected.health).await?;

    let complete = collected.failure.is_none()
        && collected.evaluated.receipt.inputs.first_failure().is_none();
    let run_id = store::record_run(
        &mut tx,
        workspace_id,
        NewRun {
            bb_workspace: &stored.bb_workspace,
            trigger: trigger_kind,
            requested_by,
            started_at: collected.started_at,
            finished_at: collected.finished_at,
            complete,
            failure: collected.failure,
            checks: &recorded,
            receipt: &collected.evaluated.receipt,
        },
    )
    .await?;

    if let Some(member_id) = requested_by {
        let run_ref = run_id.to_string();
        access::event(&mut tx, workspace_id, member_id, EVENT_COLLECTED, Some(&run_ref)).await?;
    }

    tx.commit().await?;
    Ok(recorded)
}

/// Claims and executes one due scheduled Bitbucket run across all connected workspaces.
/// Returns `Ok(true)` if a due workspace was claimed and processed.
pub async fn run_once(
    pool: &PgPool,
    seal: &TokenSeal,
    secure_deployment: bool,
) -> Result<bool, RunError> {
    let mut tx = pool.begin().await?;
    let claimed = store::claim_due(&mut tx).await?;
    tx.commit().await?;
    let Some(claim) = claimed else {
        return Ok(false);
    };
    let result = run_for_workspace(
        pool,
        seal,
        &claim.workspace_id,
        secure_deployment,
        TriggerContext::Scheduled,
    )
    .await;
    if let Ok(mut conn) = pool.acquire().await
        && store::release_lease(&mut conn, &claim).await.is_err()
    {
        tracing::warn!("Could not release Bitbucket schedule lease");
    }
    match result {
        Ok(_) | Err(RunError::NotConnected) => Ok(true),
        Err(error) => Err(error),
    }
}

/// Background polling loop checking for due Bitbucket Cloud schedules every `POLL_INTERVAL`.
pub async fn run(pool: PgPool, seal: Arc<TokenSeal>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        loop {
            match run_once(&pool, &seal, true).await {
                Ok(true) => continue,
                Ok(false) => break,
                Err(_) => {
                    tracing::warn!("Could not complete a scheduled Bitbucket Cloud run");
                    break;
                }
            }
        }
    }
}
