//! Collection runner and background scheduler for Bitbucket Cloud.
//!
//! `observe` performs all read-only Bitbucket Cloud HTTP calls without holding any database
//! connection or transaction. `run_for_workspace` acquires a per-workspace lease, reads the DB
//! snapshot first, calls `observe`, and then opens a fresh transaction (re-verifying the member
//! for manual runs, `claim_fence` on `bitbucket_connections`, and
//! `connector_inventory::disconnected_held` for all runs) before recording checks, health,
//! repositories, PR checkpoints, open emergency PRs, and the run receipt.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;
use tokio::time::Instant;

use super::{
    Config, RunFailure, TokenSeal, Trigger,
    client::{
        ApiToken, BitbucketClient, CallFailure, RepositoryInfo, SourceError, validate_api_base_url,
    },
    constants::{
        CHECKPOINT_CLOCK_SKEW_SECONDS, EVENT_COLLECTED, INITIAL_PR_LOOKBACK_HOURS, normalize_id,
        valid_braced_uuid, valid_email, valid_workspace_slug,
    },
    rules::{
        self, APPROVED_SERVICE_ACCOUNTS, APPROVED_WORKSPACE_ADMINS, EvaluatedRun,
        ManualEvidenceRecord, PullRequestObserved, RecordedHrRoster, RepositoryDecision,
        RepositoryMergedPrInputs, RetrospectiveApprovalRecord, RuleSettings, RunInputs,
        StoredRepositoryDecision,
    },
    store::{self, LeaseClaim, ManualClaim, NewRun, TestResult},
};
use crate::{
    AppState, ErrorCode, access,
    connector_contract::{
        Provider,
        health::{self, HealthChange},
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store as contract_store,
    },
    connector_inventory, hr_roster,
};

/// Why a Bitbucket collection run did not record results.
#[derive(Debug, PartialEq, Eq)]
pub enum RunError {
    /// No active connection, disconnected during collection, or replaced during collection.
    NotConnected,
    /// Another manual or scheduled run holds the lease for this workspace.
    Busy,
    /// Invalid or refused operator session/role when re-checked in the claim or recording transaction.
    Refused(StatusCode, ErrorCode),
    /// Database or contract store failure.
    Database,
    /// No free database connection within the request's time.
    ServerBusy,
}

impl From<sqlx::Error> for RunError {
    fn from(error: sqlx::Error) -> Self {
        if crate::errors::no_free_connection(&error) {
            return Self::ServerBusy;
        }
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
    /// Normalized `repository_uuid` -> `(production_branch, checkpoint)` from prior complete runs.
    pub pr_checkpoints: BTreeMap<String, (String, DateTime<Utc>)>,
    /// Normalized `repository_uuid` -> retained open emergency PRs awaiting approval or SLA expiry.
    pub open_emergency_prs: BTreeMap<String, Vec<PullRequestObserved>>,
    pub retrospective_approvals: Vec<RetrospectiveApprovalRecord>,
    pub manual_evidence: Vec<ManualEvidenceRecord>,
    pub hr_roster: hr_roster::Latest,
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

fn is_short_circuit(failure: &CallFailure) -> bool {
    matches!(
        failure.error,
        SourceError::Authentication | SourceError::RateLimited
    )
}

fn aborted_merged_pr_repositories(
    stored_repositories: &[StoredRepositoryDecision],
    fatal: &CallFailure,
) -> Vec<RepositoryMergedPrInputs> {
    let mut selected: Vec<&StoredRepositoryDecision> = stored_repositories
        .iter()
        .filter(|repo| repo.decision == Some(RepositoryDecision::Selected))
        .collect();
    selected.sort_by(|a, b| {
        (a.full_name.as_str(), a.repository_uuid.as_str())
            .cmp(&(b.full_name.as_str(), b.repository_uuid.as_str()))
    });
    selected
        .into_iter()
        .map(|repo| RepositoryMergedPrInputs {
            repository_uuid: repo.repository_uuid.clone(),
            repository_full_name: repo.full_name.clone(),
            production_branch: repo.production_branch.clone(),
            window_from: None,
            listing_failure: Some(fatal.clone()),
            pull_requests: Vec::new(),
        })
        .collect()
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
            let merged_pr_repositories =
                aborted_merged_pr_repositories(&context.stored_repositories, &auth_fail);
            let (hr_roster, hr_roster_conflicts) = context.hr_roster.into_parts();
            let inputs = RunInputs {
                bb_workspace: context.bb_workspace.clone(),
                bb_workspace_name: context.bb_workspace.clone(),
                workspace_failure: Some(auth_fail.clone()),
                repositories: Vec::new(),
                repositories_failure: Some(auth_fail.clone()),
                stored_repositories: context.stored_repositories,
                merged_pr_repositories,
                members: Vec::new(),
                members_failure: Some(auth_fail.clone()),
                member_emails_failure: None,
                workspace_permissions: Vec::new(),
                workspace_permissions_failure: Some(auth_fail.clone()),
                repository_permissions: Vec::new(),
                repository_permissions_failure: Some(auth_fail),
                hr_roster: hr_roster.map(RecordedHrRoster::from),
                hr_roster_conflicts,
                manual_evidence: context.manual_evidence,
            };
            (inputs, Some(RunFailure::TokenUnreadable))
        }
        Some(token) => {
            collect_with_token(client, token, account_email, context, started_at, deadline).await
        }
    };
    let finished_at = Utc::now().max(started_at);
    let health = rules::health(&inputs, failure);
    let evaluated = rules::evaluate_run(&workspace_id, inputs, &settings, started_at, finished_at);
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
    started_at: DateTime<Utc>,
    deadline: Instant,
) -> (RunInputs, Option<RunFailure>) {
    let bb_workspace = context.bb_workspace.clone();
    let (context_hr_roster, context_hr_conflicts) = context.hr_roster.into_parts();

    // 1. Verify workspace metadata (scope: read:workspace:bitbucket).
    let ws_result = client
        .workspace(token, account_email, &bb_workspace, deadline)
        .await;
    if let Err(failure) = &ws_result
        && is_short_circuit(failure)
    {
        let fatal = failure.clone();
        let merged_pr_repositories =
            aborted_merged_pr_repositories(&context.stored_repositories, &fatal);
        let inputs = RunInputs {
            bb_workspace: bb_workspace.clone(),
            bb_workspace_name: bb_workspace,
            workspace_failure: Some(fatal.clone()),
            repositories: Vec::new(),
            repositories_failure: Some(fatal.clone()),
            stored_repositories: context.stored_repositories,
            merged_pr_repositories,
            members: Vec::new(),
            members_failure: Some(fatal.clone()),
            member_emails_failure: None,
            workspace_permissions: Vec::new(),
            workspace_permissions_failure: Some(fatal.clone()),
            repository_permissions: Vec::new(),
            repository_permissions_failure: Some(fatal),
            hr_roster: context_hr_roster.map(RecordedHrRoster::from),
            hr_roster_conflicts: context_hr_conflicts,
            manual_evidence: context.manual_evidence,
        };
        let failure = classify_run_failure(&inputs);
        return (inputs, failure);
    }

    let (bb_workspace_name, mut workspace_scope_verified, workspace_failure) = match ws_result {
        Ok(info) => (info.name, true, None),
        Err(failure) => (bb_workspace.clone(), false, Some(failure)),
    };

    // 2. List all repositories in workspace (scope: read:repository:bitbucket).
    let repos_listing = client
        .repositories(token, account_email, &bb_workspace, deadline)
        .await;
    if let Some(fatal) = repos_listing
        .failure
        .as_ref()
        .filter(|failure| is_short_circuit(failure))
        .cloned()
    {
        let merged_pr_repositories =
            aborted_merged_pr_repositories(&context.stored_repositories, &fatal);
        let inputs = RunInputs {
            bb_workspace,
            bb_workspace_name,
            workspace_failure,
            repositories: repos_listing.items,
            repositories_failure: repos_listing.failure,
            stored_repositories: context.stored_repositories,
            merged_pr_repositories,
            members: Vec::new(),
            members_failure: Some(fatal.clone()),
            member_emails_failure: None,
            workspace_permissions: Vec::new(),
            workspace_permissions_failure: Some(fatal.clone()),
            repository_permissions: Vec::new(),
            repository_permissions_failure: Some(fatal),
            hr_roster: context_hr_roster.map(RecordedHrRoster::from),
            hr_roster_conflicts: context_hr_conflicts,
            manual_evidence: context.manual_evidence,
        };
        let failure = classify_run_failure(&inputs);
        return (inputs, failure);
    }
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

    // 3. Collect merged PRs into production branch for each selected repository, windowed by the
    //    repository's last complete checkpoint and merging retained open emergency PRs.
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
    let mut short_circuit: Option<CallFailure> = None;

    for repo in &selected_repos {
        let norm_uuid = normalize_id(&repo.repository_uuid);
        let live = live_by_uuid.get(&norm_uuid).copied();
        let slug = live.map_or(repo.slug.as_str(), |item| item.slug.as_str());
        let full_name = live.map_or(repo.full_name.as_str(), |item| item.full_name.as_str());

        if let Some(fatal) = &short_circuit {
            merged_pr_repositories.push(RepositoryMergedPrInputs {
                repository_uuid: repo.repository_uuid.clone(),
                repository_full_name: full_name.to_owned(),
                production_branch: repo.production_branch.clone(),
                window_from: None,
                listing_failure: Some(fatal.clone()),
                pull_requests: Vec::new(),
            });
            continue;
        }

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
                window_from: None,
                listing_failure: None,
                pull_requests: Vec::new(),
            });
            continue;
        };

        let window_from = Some(
            context
                .pr_checkpoints
                .get(&norm_uuid)
                .filter(|(branch, _)| branch.trim() == production_branch)
                .map(|(_, checkpoint)| (*checkpoint).min(started_at))
                .unwrap_or_else(|| started_at - TimeDelta::hours(INITIAL_PR_LOOKBACK_HOURS)),
        );

        let prs_listing = client
            .merged_pull_requests(
                token,
                account_email,
                &bb_workspace,
                slug,
                Some(production_branch),
                window_from,
                Some(started_at),
                deadline,
            )
            .await;
        if let Some(fatal) = prs_listing
            .failure
            .as_ref()
            .filter(|failure| is_short_circuit(failure))
            .cloned()
        {
            short_circuit = Some(fatal);
            merged_pr_repositories.push(RepositoryMergedPrInputs {
                repository_uuid: repo.repository_uuid.clone(),
                repository_full_name: full_name.to_owned(),
                production_branch: Some(production_branch.to_owned()),
                window_from,
                listing_failure: prs_listing.failure,
                pull_requests: Vec::new(),
            });
            continue;
        }

        let mut target_prs: Vec<_> = prs_listing
            .items
            .into_iter()
            .filter(|pr| {
                pr.state
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|state| state.eq_ignore_ascii_case("MERGED"))
                    && pr.destination_branch.as_deref().map(str::trim) == Some(production_branch)
            })
            .collect();
        target_prs.sort_by_key(|pr| pr.id);
        target_prs.dedup_by_key(|pr| pr.id);

        let mut pull_requests = Vec::with_capacity(target_prs.len());
        let mut fetched_ids = BTreeSet::new();
        let mut listing_failure = prs_listing.failure;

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
            if let Err(failure) = &detail
                && is_short_circuit(failure)
            {
                let fatal = failure.clone();
                short_circuit = Some(fatal.clone());
                listing_failure = listing_failure.or(Some(fatal.clone()));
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
                    updated_on: summary.updated_on,
                    detail_failure: Some(fatal.clone()),
                    participants_complete: false,
                    participants: Vec::new(),
                    activity_complete: false,
                    activity_failure: Some(fatal),
                    approvals: Vec::new(),
                    updates: Vec::new(),
                    retrospective_approval: retro_by_key
                        .get(&(norm_uuid.clone(), summary.id))
                        .cloned(),
                });
                break;
            }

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
            let activity_fatal = activity
                .failure
                .as_ref()
                .filter(|failure| is_short_circuit(failure))
                .cloned();
            let retrospective_approval =
                retro_by_key.get(&(norm_uuid.clone(), summary.id)).cloned();
            fetched_ids.insert(summary.id);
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
                        updated_on: detail.updated_on.or(summary.updated_on),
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
                        updated_on: summary.updated_on,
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
            if let Some(fatal) = activity_fatal {
                short_circuit = Some(fatal.clone());
                listing_failure = listing_failure.or(Some(fatal));
                break;
            }
        }

        // Retain open emergency PRs from prior complete runs until approved or expired.
        if short_circuit.is_none()
            && let Some(cached) = context.open_emergency_prs.get(&norm_uuid)
        {
            for open_pr in cached {
                if open_pr.production_branch.trim() != production_branch
                    || fetched_ids.contains(&open_pr.pull_request_id)
                {
                    continue;
                }
                let mut retained = open_pr.clone();
                retained.repository_full_name = full_name.to_owned();
                retained.retrospective_approval = retro_by_key
                    .get(&(norm_uuid.clone(), retained.pull_request_id))
                    .cloned();
                pull_requests.push(retained);
            }
            pull_requests.sort_by_key(|pr| pr.pull_request_id);
        }

        merged_pr_repositories.push(RepositoryMergedPrInputs {
            repository_uuid: repo.repository_uuid.clone(),
            repository_full_name: full_name.to_owned(),
            production_branch: Some(production_branch.to_owned()),
            window_from,
            listing_failure,
            pull_requests,
        });
    }

    if let Some(fatal) = short_circuit {
        let inputs = RunInputs {
            bb_workspace,
            bb_workspace_name,
            workspace_failure,
            repositories: repos_listing.items,
            repositories_failure: repos_listing.failure,
            stored_repositories: context.stored_repositories,
            merged_pr_repositories,
            members: Vec::new(),
            members_failure: Some(fatal.clone()),
            member_emails_failure: None,
            workspace_permissions: Vec::new(),
            workspace_permissions_failure: Some(fatal.clone()),
            repository_permissions: Vec::new(),
            repository_permissions_failure: Some(fatal),
            hr_roster: context_hr_roster.map(RecordedHrRoster::from),
            hr_roster_conflicts: context_hr_conflicts,
            manual_evidence: context.manual_evidence,
        };
        let failure = classify_run_failure(&inputs);
        return (inputs, failure);
    }

    // 4a. List all workspace members (scope: read:workspace:bitbucket). Bitbucket omits
    //     `user.email` on unfiltered listings.
    let mut members_listing = client
        .workspace_members(token, account_email, &bb_workspace, deadline)
        .await;
    if let Some(fatal) = members_listing
        .failure
        .as_ref()
        .filter(|failure| is_short_circuit(failure))
        .cloned()
    {
        let inputs = RunInputs {
            bb_workspace,
            bb_workspace_name,
            workspace_failure,
            repositories: repos_listing.items,
            repositories_failure: repos_listing.failure,
            stored_repositories: context.stored_repositories,
            merged_pr_repositories,
            members: members_listing.items,
            members_failure: members_listing.failure,
            member_emails_failure: None,
            workspace_permissions: Vec::new(),
            workspace_permissions_failure: Some(fatal.clone()),
            repository_permissions: Vec::new(),
            repository_permissions_failure: Some(fatal),
            hr_roster: context_hr_roster.map(RecordedHrRoster::from),
            hr_roster_conflicts: context_hr_conflicts,
            manual_evidence: context.manual_evidence,
        };
        let failure = classify_run_failure(&inputs);
        return (inputs, failure);
    }
    if members_listing.failure.is_none() {
        workspace_scope_verified = true;
    }

    // 4b. Correlate member UUIDs with verified emails in batches of at most 90 addresses using
    //     `q=user.email IN (...)&fields=+values.user.email`, unioning valid emails from the HR
    //     roster, `approved_workspace_admins`, and `approved_service_accounts` even when `hr_roster`
    //     is absent (325-54).
    let mut lookup_email_set: BTreeSet<String> = BTreeSet::new();
    if let Some(recorded) = context_hr_roster.as_ref() {
        for person in &recorded.roster.people {
            if let Some(email) = person.work_email.as_deref() {
                let norm = normalize_id(email);
                if valid_email(&norm) {
                    lookup_email_set.insert(norm);
                }
            }
        }
        if recorded.roster.complete {
            for conflict in &recorded.roster.conflicts {
                let norm = normalize_id(&conflict.work_email);
                if valid_email(&norm) {
                    lookup_email_set.insert(norm);
                }
            }
        }
    }
    for entry in context
        .settings
        .workspace_admins
        .names(APPROVED_WORKSPACE_ADMINS.key)
        .into_iter()
        .flatten()
        .chain(
            context
                .settings
                .accounts_linked
                .names(APPROVED_SERVICE_ACCOUNTS.key)
                .into_iter()
                .flatten(),
        )
    {
        let norm = normalize_id(&entry);
        if valid_email(&norm) {
            lookup_email_set.insert(norm);
        }
    }
    let lookup_emails: Vec<String> = lookup_email_set.into_iter().collect();

    let mut email_by_uuid: BTreeMap<String, String> = BTreeMap::new();
    let mut member_emails_failure: Option<CallFailure> = None;

    if members_listing.failure.is_none() && !lookup_emails.is_empty() {
        let email_lookup = client
            .workspace_members_by_emails(
                token,
                account_email,
                &bb_workspace,
                &lookup_emails,
                workspace_scope_verified,
                deadline,
            )
            .await;
        email_by_uuid = email_lookup.emails_by_uuid;
        for member in &mut members_listing.items {
            if member.email.is_none()
                && let Some(email) = email_by_uuid.get(&normalize_id(&member.uuid))
            {
                member.email = Some(email.clone());
            }
        }
        if let Some(fatal) = email_lookup
            .failure
            .as_ref()
            .filter(|failure| is_short_circuit(failure))
            .cloned()
        {
            let inputs = RunInputs {
                bb_workspace,
                bb_workspace_name,
                workspace_failure,
                repositories: repos_listing.items,
                repositories_failure: repos_listing.failure,
                stored_repositories: context.stored_repositories,
                merged_pr_repositories,
                members: members_listing.items,
                members_failure: members_listing.failure,
                member_emails_failure: email_lookup.failure,
                workspace_permissions: Vec::new(),
                workspace_permissions_failure: Some(fatal.clone()),
                repository_permissions: Vec::new(),
                repository_permissions_failure: Some(fatal),
                hr_roster: context_hr_roster.map(RecordedHrRoster::from),
                hr_roster_conflicts: context_hr_conflicts,
                manual_evidence: context.manual_evidence,
            };
            let failure = classify_run_failure(&inputs);
            return (inputs, failure);
        }
        member_emails_failure = email_lookup.failure;
    }

    // 5. List workspace permissions (scope: read:workspace:bitbucket; admin-gated when enforced).
    let mut ws_perms_listing = client
        .workspace_permissions(
            token,
            account_email,
            &bb_workspace,
            workspace_scope_verified,
            deadline,
        )
        .await;
    for perm in &mut ws_perms_listing.items {
        if perm.email.is_none()
            && let Some(email) = email_by_uuid.get(&normalize_id(&perm.user_uuid))
        {
            perm.email = Some(email.clone());
        }
    }
    if let Some(fatal) = ws_perms_listing
        .failure
        .as_ref()
        .filter(|failure| is_short_circuit(failure))
        .cloned()
    {
        let inputs = RunInputs {
            bb_workspace,
            bb_workspace_name,
            workspace_failure,
            repositories: repos_listing.items,
            repositories_failure: repos_listing.failure,
            stored_repositories: context.stored_repositories,
            merged_pr_repositories,
            members: members_listing.items,
            members_failure: members_listing.failure,
            member_emails_failure,
            workspace_permissions: ws_perms_listing.items,
            workspace_permissions_failure: ws_perms_listing.failure,
            repository_permissions: Vec::new(),
            repository_permissions_failure: Some(fatal),
            hr_roster: context_hr_roster.map(RecordedHrRoster::from),
            hr_roster_conflicts: context_hr_conflicts,
            manual_evidence: context.manual_evidence,
        };
        let failure = classify_run_failure(&inputs);
        return (inputs, failure);
    }

    // 6. List effective repository permissions for has_2fa_enabled (requires both workspace and
    //    repository read scopes and workspace administrator role on the service account).
    let repo_perms_listing = client
        .repository_permissions(
            token,
            account_email,
            &bb_workspace,
            workspace_scope_verified,
            repository_scope_verified,
            deadline,
        )
        .await;

    let inputs = RunInputs {
        bb_workspace,
        bb_workspace_name,
        workspace_failure,
        repositories: repos_listing.items,
        repositories_failure: repos_listing.failure,
        stored_repositories: context.stored_repositories,
        merged_pr_repositories,
        members: members_listing.items,
        members_failure: members_listing.failure,
        member_emails_failure,
        workspace_permissions: ws_perms_listing.items,
        workspace_permissions_failure: ws_perms_listing.failure,
        repository_permissions: repo_perms_listing.items,
        repository_permissions_failure: repo_perms_listing.failure,
        hr_roster: context_hr_roster.map(RecordedHrRoster::from),
        hr_roster_conflicts: context_hr_conflicts,
        manual_evidence: context.manual_evidence,
    };
    let failure = classify_run_failure(&inputs);
    (inputs, failure)
}

fn classify_run_failure(inputs: &RunInputs) -> Option<RunFailure> {
    inputs.prioritized_failure().map(|error| match error {
        SourceError::Authentication => RunFailure::TokenRefused,
        SourceError::ScopeDenied => RunFailure::ScopeDenied,
        SourceError::RateLimited => RunFailure::RateLimited,
        SourceError::NotFound
        | SourceError::BranchNotFound
        | SourceError::PaginationGap
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge
        | SourceError::WorkspaceAdminRequired => RunFailure::Unavailable,
    })
}

/// Ends the claim's lease. A run that recorded nothing is due again soon.
async fn release_claim<T>(pool: &PgPool, claim: &LeaseClaim, result: &Result<T, RunError>) {
    if matches!(result, Err(RunError::Database | RunError::ServerBusy)) {
        release_unrecorded(
            pool,
            Provider::Bitbucket,
            &claim.workspace_id,
            claim.claim_fence,
        )
        .await;
    } else if let Ok(mut conn) = pool.acquire().await
        && store::release_lease(&mut conn, claim).await.is_err()
    {
        tracing::warn!("Could not release Bitbucket collection lease");
    }
}

/// Runs one full manual collection for `workspace_id`, acquiring a per-workspace lease first so
/// concurrent manual or scheduled runs cannot overlap, and always releasing the lease on exit.
pub async fn run_for_workspace(
    pool: &PgPool,
    seal: &TokenSeal,
    workspace_id: &str,
    secure_deployment: bool,
    trigger: TriggerContext<'_>,
) -> Result<Vec<TestResult>, RunError> {
    let claim = {
        let mut tx = pool.begin().await?;
        // Verify the operator's session and sign-in policy BEFORE `claim_manual` mutates
        // `claim_fence` or `lease_until` (325-62).
        if let TriggerContext::Manual {
            state,
            headers,
            member,
        } = trigger
        {
            access::require_same_member(&mut tx, state, headers, member)
                .await
                .map_err(|error| RunError::Refused(error.status(), error.code()))?;
        }
        let claim = match store::claim_manual(&mut tx, workspace_id).await? {
            ManualClaim::Claimed(claim) => claim,
            ManualClaim::Busy => return Err(RunError::Busy),
            ManualClaim::NotConnected => return Err(RunError::NotConnected),
        };
        tx.commit().await?;
        claim
    };
    let result = execute_claimed_run(pool, seal, secure_deployment, &claim, trigger).await;
    release_claim(pool, &claim, &result).await;
    result
}

async fn execute_claimed_run(
    pool: &PgPool,
    seal: &TokenSeal,
    secure_deployment: bool,
    claim: &LeaseClaim,
    trigger: TriggerContext<'_>,
) -> Result<Vec<TestResult>, RunError> {
    let workspace_id = claim.workspace_id.as_str();
    let (stored, context) = {
        let mut conn = pool.acquire().await?;
        let Some(stored) = store::connection(&mut conn, workspace_id, false).await? else {
            return Err(RunError::NotConnected);
        };
        if stored.disconnected_at.is_some() || stored.claim_fence != claim.claim_fence {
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
        let pr_checkpoints = store::list_pr_checkpoints(&mut conn, workspace_id)
            .await?
            .into_iter()
            .map(|row| {
                (
                    normalize_id(&row.repository_uuid),
                    (row.production_branch, row.checkpoint),
                )
            })
            .collect();
        let mut open_emergency_prs: BTreeMap<String, Vec<PullRequestObserved>> = BTreeMap::new();
        for pr in store::list_open_emergency_prs(&mut conn, workspace_id).await? {
            open_emergency_prs
                .entry(normalize_id(&pr.repository_uuid))
                .or_default()
                .push(pr);
        }
        let retrospective_approvals =
            store::list_retrospective_approvals(&mut conn, workspace_id).await?;
        let manual_evidence = store::latest_manual_evidence(&mut conn, workspace_id).await?;
        let hr_roster = hr_roster::latest_for_checks(&mut conn, workspace_id, Utc::now()).await?;
        let settings = RuleSettings::resolve(&mut conn, workspace_id).await?;
        let bb_workspace = stored.bb_workspace.clone();
        (
            stored,
            ObservationContext {
                workspace_id: workspace_id.to_owned(),
                bb_workspace,
                stored_repositories,
                pr_checkpoints,
                open_emergency_prs,
                retrospective_approvals,
                manual_evidence,
                hr_roster,
                settings,
            },
        )
    };

    // Re-validate stored target URL and workspace slug on every run before any HTTP call.
    if !valid_workspace_slug(&stored.bb_workspace) {
        return Err(RunError::NotConnected);
    }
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
    drop(token);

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
                .map_err(|error| RunError::Refused(error.status(), error.code()))?;
            (Trigger::Manual, Some(member.member_id.as_str()))
        }
    };

    // Canonical lock order (325-56): ALWAYS lock `connector_inventory` BEFORE `bitbucket_connections`.
    if connector_inventory::disconnected_held(&mut tx, workspace_id, Provider::Bitbucket).await?
        || !store::still_connected(&mut tx, workspace_id, claim.claim_fence).await?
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

    // Canonical evidence-retention lock order (`audit::evidence_retention::engine`): persist
    // `bitbucket_workspace_identities` (`PR.6`, `L3(S, PR)`) and observed PR authors AFTER all
    // `checks` (`L3(S, CR)`) writes and BEFORE `access_events` (`L3(S, AL)`).
    {
        let inputs = &collected.evaluated.receipt.inputs;
        let mut identities: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
        for member in &inputs.members {
            if valid_braced_uuid(&member.uuid) {
                identities.insert(
                    normalize_id(&member.uuid),
                    (member.account_id.clone(), member.display_name.clone()),
                );
            }
        }
        for perm in &inputs.workspace_permissions {
            if valid_braced_uuid(&perm.user_uuid) {
                identities
                    .entry(normalize_id(&perm.user_uuid))
                    .or_insert_with(|| (perm.account_id.clone(), perm.display_name.clone()));
            }
        }
        for perm in &inputs.repository_permissions {
            if valid_braced_uuid(&perm.user_uuid) {
                identities
                    .entry(normalize_id(&perm.user_uuid))
                    .or_insert_with(|| (None, perm.display_name.clone()));
            }
        }
        let identity_rows: Vec<(String, Option<String>, Option<String>)> = identities
            .into_iter()
            .map(|(uuid, (account_id, display_name))| (uuid, account_id, display_name))
            .collect();
        store::sync_workspace_identities(
            &mut tx,
            workspace_id,
            &identity_rows,
            inputs.members_failure.is_none(),
        )
        .await?;

        let mut pr_authors: Vec<(&str, i64, String)> = Vec::new();
        for repo in &inputs.merged_pr_repositories {
            for pr in &repo.pull_requests {
                if let Ok(pr_id) = i64::try_from(pr.pull_request_id)
                    && pr_id > 0
                    && let Some(author_uuid) = pr
                        .author
                        .as_ref()
                        .and_then(|author| author.uuid.as_deref())
                        .map(str::trim)
                        .filter(|uuid| valid_braced_uuid(uuid))
                {
                    pr_authors.push((
                        repo.repository_uuid.as_str(),
                        pr_id,
                        normalize_id(author_uuid),
                    ));
                }
            }
        }
        store::upsert_pr_authors(&mut tx, workspace_id, &pr_authors).await?;
    }

    health::record_change(&mut tx, workspace_id, Provider::Bitbucket, collected.health).await?;

    // Exclude WorkspaceAdminRequired (already filtered out by prioritized_failure) from failing
    // `complete` on documented non-admin setups while keeping exact per-check coverage gaps.
    let complete = collected.failure.is_none();

    // Advance PR checkpoints and update retained open emergency PRs ONLY when the run could judge
    // every PR in the repository's window: run complete, both `emergency_title_marker` and
    // `retrospective_approval_window_days` configured, listing complete, and every PR has
    // complete participants and activity (325-51). Advance to `started_at` minus the clock-skew
    // margin (`CHECKPOINT_CLOCK_SKEW_SECONDS`) so minor clock drift never skips PRs (325-62).
    let merged_pr_settings = collected.evaluated.receipt.settings.to_settings().merged_pr;
    if complete && rules::merged_pr::settings_configured(&merged_pr_settings) {
        let checkpoint_at =
            collected.started_at - TimeDelta::seconds(CHECKPOINT_CLOCK_SKEW_SECONDS);
        let selected_repo_uuids: Vec<&str> = collected
            .evaluated
            .receipt
            .inputs
            .merged_pr_repositories
            .iter()
            .map(|repo| repo.repository_uuid.as_str())
            .collect();
        store::prune_unselected_open_emergency_prs(&mut tx, workspace_id, &selected_repo_uuids)
            .await?;

        let mut open_by_repo: BTreeMap<String, Vec<&PullRequestObserved>> = BTreeMap::new();
        for pr in &collected.evaluated.open_emergency_prs {
            open_by_repo
                .entry(normalize_id(&pr.repository_uuid))
                .or_default()
                .push(pr);
        }

        for repo in &collected.evaluated.receipt.inputs.merged_pr_repositories {
            let Some(branch) = repo
                .production_branch
                .as_deref()
                .map(str::trim)
                .filter(|branch| !branch.is_empty())
            else {
                continue;
            };
            let repo_judgeable = repo.listing_failure.is_none()
                && repo.pull_requests.iter().all(|pr| {
                    pr.detail_failure.is_none()
                        && pr.activity_failure.is_none()
                        && pr.participants_complete
                        && pr.activity_complete
                });
            if repo_judgeable {
                store::advance_pr_checkpoint(
                    &mut tx,
                    workspace_id,
                    &repo.repository_uuid,
                    branch,
                    checkpoint_at,
                )
                .await?;
                let repo_open = open_by_repo
                    .get(&normalize_id(&repo.repository_uuid))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                store::sync_open_emergency_prs_for_repo(
                    &mut tx,
                    workspace_id,
                    &repo.repository_uuid,
                    repo_open,
                )
                .await?;
            }
        }
    }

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
        access::event(
            &mut tx,
            workspace_id,
            member_id,
            EVENT_COLLECTED,
            Some(&run_ref),
        )
        .await?;
    }

    tx.commit().await?;
    Ok(recorded)
}

/// Claims and executes at most one due scheduled Bitbucket run for the configured workspace.
/// Returns `Ok(true)` if a due run was claimed and processed.
pub async fn run_once(pool: &PgPool, config: &Config) -> Result<bool, RunError> {
    let mut tx = pool.begin().await?;
    let claimed = store::claim_due(&mut tx, config.workspace()).await?;
    tx.commit().await?;
    let Some(claim) = claimed else {
        return Ok(false);
    };
    let result = execute_claimed_run(
        pool,
        config.seal(),
        config.secure(),
        &claim,
        TriggerContext::Scheduled,
    )
    .await;
    release_claim(pool, &claim, &result).await;
    match result {
        Ok(_) | Err(RunError::NotConnected) => Ok(true),
        Err(error) => Err(error),
    }
}

/// Background polling loop checking for due Bitbucket Cloud schedules every `POLL_INTERVAL`.
pub async fn run(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        loop {
            match run_once(&pool, &config).await {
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
