//! All 9 critical Bitbucket Cloud compliance rules (IAN-217), their catalog metadata,
//! operator parameters, portable replay judges, and deterministic offline run receipts.

pub(crate) mod manual;
pub(crate) mod merged_pr;
pub(crate) mod workspace;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

#[cfg(test)]
pub(crate) use self::{
    manual::MANUAL_EVIDENCE_PERIOD_DAYS, workspace::APPROVED_PUBLIC_REPOSITORIES,
};
pub use self::{
    manual::ManualEvidenceRecord,
    merged_pr::{
        EMERGENCY_TITLE_MARKER, RETROSPECTIVE_WINDOW_DAYS, RULE as MERGED_PR_APPROVED,
        RetrospectiveApprovalRecord,
    },
    workspace::{NotCoveredChange, NotCoveredEntry, RepositoryDecision},
};
pub(crate) use self::{
    manual::{
        APPROVALS_REQUIRED_PARAMETERS, APPROVALS_REQUIRED_TO_MERGE, BRANCH_RESTRICTED_PARAMETERS,
        MANUAL_RULE_IDS, PRODUCTION_BRANCH_RESTRICTED, WORKSPACE_2FA_PARAMETERS,
        WORKSPACE_2FA_REQUIRED,
    },
    merged_pr::{
        PARAMETERS as MERGED_PR_PARAMETERS, PullRequestObserved, PullRequestReceipt,
        RepositoryMergedPrInputs,
    },
    workspace::{
        ACCOUNTS_LINKED_PARAMETERS, ACCOUNTS_LINKED_TO_PEOPLE, APPROVED_SERVICE_ACCOUNTS,
        APPROVED_WORKSPACE_ADMINS, IN_SCOPE_REPOSITORIES_COVERED, MEMBERS_2FA,
        REPOSITORY_VISIBILITY_APPROVED, REPOSITORY_VISIBILITY_PARAMETERS, StoredRepositoryDecision,
        WORKSPACE_ADMINS_APPROVED, WORKSPACE_ADMINS_PARAMETERS, compute_not_covered,
    },
};
use crate::{
    bitbucket::{
        RunFailure,
        client::{
            CallFailure, RepositoryInfo, RepositoryPermission, SourceError, WorkspaceMember,
            WorkspacePermission,
        },
        constants::normalize_id,
    },
    connector_contract::{
        CheckResult, CoverageReason, Outcome, RuleIdentity, Target,
        catalog::CatalogRule,
        health::{HealthChange, HealthState},
        portable::{self, Judge},
    },
    hr_roster,
    test_settings::{self, RuleParameters, Setting, Settings},
};

pub(crate) const RECEIPT_FORMAT: &str = "open-compliance.bitbucket-run-receipt.v1";

/// Every critical Bitbucket Cloud rule (IAN-217).
pub const RULES: [RuleIdentity; 9] = [
    MERGED_PR_APPROVED,
    PRODUCTION_BRANCH_RESTRICTED,
    APPROVALS_REQUIRED_TO_MERGE,
    WORKSPACE_2FA_REQUIRED,
    MEMBERS_2FA,
    WORKSPACE_ADMINS_APPROVED,
    ACCOUNTS_LINKED_TO_PEOPLE,
    REPOSITORY_VISIBILITY_APPROVED,
    IN_SCOPE_REPOSITORIES_COVERED,
];

/// Shipped test catalog entries for all 9 Bitbucket Cloud rules.
pub const CATALOG: [CatalogRule; 9] = [
    merged_pr::CATALOG,
    manual::CATALOG[0],
    manual::CATALOG[1],
    manual::CATALOG[2],
    workspace::CATALOG[0],
    workspace::CATALOG[1],
    workspace::CATALOG[2],
    workspace::CATALOG[3],
    workspace::CATALOG[4],
];

/// Operator parameters for the 7 Bitbucket Cloud rules that take organization-specific settings.
pub const PARAMETERS: [RuleParameters; 7] = [
    MERGED_PR_PARAMETERS,
    BRANCH_RESTRICTED_PARAMETERS,
    APPROVALS_REQUIRED_PARAMETERS,
    WORKSPACE_2FA_PARAMETERS,
    WORKSPACE_ADMINS_PARAMETERS,
    ACCOUNTS_LINKED_PARAMETERS,
    REPOSITORY_VISIBILITY_PARAMETERS,
];

/// Portable replay judges for all 9 Bitbucket Cloud rules.
pub const JUDGES: [Judge; 9] = [
    merged_pr::JUDGE,
    manual::JUDGES[0],
    manual::JUDGES[1],
    manual::JUDGES[2],
    workspace::JUDGES[0],
    workspace::JUDGES[1],
    workspace::JUDGES[2],
    workspace::JUDGES[3],
    workspace::JUDGES[4],
];

/// Resolved operator settings for one Bitbucket Cloud collection run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuleSettings {
    pub(crate) merged_pr: Settings,
    pub(crate) branch_restricted: Settings,
    pub(crate) approvals_required: Settings,
    pub(crate) workspace_2fa: Settings,
    pub(crate) workspace_admins: Settings,
    pub(crate) accounts_linked: Settings,
    pub(crate) repository_visibility: Settings,
}

impl RuleSettings {
    /// Reads the current `test_settings` for all 7 parameterized Bitbucket rules in one snapshot.
    pub(crate) async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            merged_pr: test_settings::resolve(connection, workspace, &MERGED_PR_PARAMETERS).await?,
            branch_restricted: test_settings::resolve(
                connection,
                workspace,
                &BRANCH_RESTRICTED_PARAMETERS,
            )
            .await?,
            approvals_required: test_settings::resolve(
                connection,
                workspace,
                &APPROVALS_REQUIRED_PARAMETERS,
            )
            .await?,
            workspace_2fa: test_settings::resolve(connection, workspace, &WORKSPACE_2FA_PARAMETERS)
                .await?,
            workspace_admins: test_settings::resolve(
                connection,
                workspace,
                &WORKSPACE_ADMINS_PARAMETERS,
            )
            .await?,
            accounts_linked: test_settings::resolve(
                connection,
                workspace,
                &ACCOUNTS_LINKED_PARAMETERS,
            )
            .await?,
            repository_visibility: test_settings::resolve(
                connection,
                workspace,
                &REPOSITORY_VISIBILITY_PARAMETERS,
            )
            .await?,
        })
    }

    pub(crate) fn conforms(&self) -> bool {
        self.merged_pr.conforms(MERGED_PR_PARAMETERS.parameters)
            && self
                .branch_restricted
                .conforms(BRANCH_RESTRICTED_PARAMETERS.parameters)
            && self
                .approvals_required
                .conforms(APPROVALS_REQUIRED_PARAMETERS.parameters)
            && self
                .workspace_2fa
                .conforms(WORKSPACE_2FA_PARAMETERS.parameters)
            && self
                .workspace_admins
                .conforms(WORKSPACE_ADMINS_PARAMETERS.parameters)
            && self
                .accounts_linked
                .conforms(ACCOUNTS_LINKED_PARAMETERS.parameters)
            && self
                .repository_visibility
                .conforms(REPOSITORY_VISIBILITY_PARAMETERS.parameters)
    }

    pub(crate) fn recorded(&self) -> RecordedRuleSettings {
        RecordedRuleSettings {
            merged_pr: self.merged_pr.all().to_vec(),
            branch_restricted: self.branch_restricted.all().to_vec(),
            approvals_required: self.approvals_required.all().to_vec(),
            workspace_2fa: self.workspace_2fa.all().to_vec(),
            workspace_admins: self.workspace_admins.all().to_vec(),
            accounts_linked: self.accounts_linked.all().to_vec(),
            repository_visibility: self.repository_visibility.all().to_vec(),
        }
    }
}

/// Serializable snapshot of the settings recorded in a run receipt for offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedRuleSettings {
    pub(crate) merged_pr: Vec<Setting>,
    pub(crate) branch_restricted: Vec<Setting>,
    pub(crate) approvals_required: Vec<Setting>,
    pub(crate) workspace_2fa: Vec<Setting>,
    pub(crate) workspace_admins: Vec<Setting>,
    pub(crate) accounts_linked: Vec<Setting>,
    pub(crate) repository_visibility: Vec<Setting>,
}

impl RecordedRuleSettings {
    pub(crate) fn to_settings(&self) -> RuleSettings {
        RuleSettings {
            merged_pr: Settings::new(self.merged_pr.clone()),
            branch_restricted: Settings::new(self.branch_restricted.clone()),
            approvals_required: Settings::new(self.approvals_required.clone()),
            workspace_2fa: Settings::new(self.workspace_2fa.clone()),
            workspace_admins: Settings::new(self.workspace_admins.clone()),
            accounts_linked: Settings::new(self.accounts_linked.clone()),
            repository_visibility: Settings::new(self.repository_visibility.clone()),
        }
    }
}

/// Recorded HR roster snapshot serialized inside the Bitbucket run receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedHrRoster {
    pub(crate) provider: crate::connector_contract::Provider,
    pub(crate) roster: hr_roster::Roster,
}

impl From<hr_roster::Recorded> for RecordedHrRoster {
    fn from(recorded: hr_roster::Recorded) -> Self {
        Self {
            provider: recorded.provider,
            roster: recorded.roster,
        }
    }
}

impl RecordedHrRoster {
    fn as_recorded(&self) -> hr_roster::Recorded {
        hr_roster::Recorded {
            provider: self.provider,
            roster: self.roster.clone(),
        }
    }
}

/// Every Bitbucket Cloud fact read during one collection run. Contains zero tokens or secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RunInputs {
    pub(crate) bb_workspace: String,
    pub(crate) bb_workspace_name: String,
    #[serde(default)]
    pub(crate) workspace_failure: Option<CallFailure>,
    pub(crate) repositories: Vec<RepositoryInfo>,
    pub(crate) repositories_failure: Option<CallFailure>,
    pub(crate) stored_repositories: Vec<StoredRepositoryDecision>,
    pub(crate) merged_pr_repositories: Vec<RepositoryMergedPrInputs>,
    pub(crate) members: Vec<WorkspaceMember>,
    pub(crate) members_failure: Option<CallFailure>,
    #[serde(default)]
    pub(crate) member_emails_failure: Option<CallFailure>,
    pub(crate) workspace_permissions: Vec<WorkspacePermission>,
    pub(crate) workspace_permissions_failure: Option<CallFailure>,
    pub(crate) repository_permissions: Vec<RepositoryPermission>,
    pub(crate) repository_permissions_failure: Option<CallFailure>,
    pub(crate) hr_roster: Option<RecordedHrRoster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) hr_roster_conflicts: Vec<crate::connector_contract::Provider>,
    pub(crate) manual_evidence: Vec<ManualEvidenceRecord>,
}

impl RunInputs {
    fn visit_failures(&self, mut f: impl FnMut(&CallFailure)) {
        for failure in [
            self.workspace_failure.as_ref(),
            self.repositories_failure.as_ref(),
            self.members_failure.as_ref(),
            self.member_emails_failure.as_ref(),
            self.workspace_permissions_failure.as_ref(),
            self.repository_permissions_failure.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            f(failure);
        }
        for repo in &self.merged_pr_repositories {
            if let Some(failure) = &repo.listing_failure {
                f(failure);
            }
            for pr in &repo.pull_requests {
                if let Some(failure) = &pr.detail_failure {
                    f(failure);
                }
                if let Some(failure) = &pr.activity_failure {
                    f(failure);
                }
            }
        }
    }

    /// Highest-priority non-admin provider failure recorded anywhere in this run.
    ///
    /// A production branch that does not exist (`BranchNotFound`) is a setting to correct, and
    /// documented non-admin permission limits (`WorkspaceAdminRequired`) are excluded from run
    /// failure and health degradation so healthy non-admin setups keep `complete = true` and
    /// `HealthState::Verified` while individual admin-gated checks record exact coverage gaps.
    pub(crate) fn prioritized_failure(&self) -> Option<SourceError> {
        let mut saw_auth = false;
        let mut saw_scope = false;
        let mut saw_rate = false;
        let mut saw_pagination = false;
        let mut saw_unavailable = false;
        self.visit_failures(|failure| match failure.error {
            SourceError::Authentication => saw_auth = true,
            SourceError::ScopeDenied => saw_scope = true,
            SourceError::RateLimited => saw_rate = true,
            SourceError::PaginationGap => saw_pagination = true,
            SourceError::NotFound
            | SourceError::Unavailable
            | SourceError::InvalidResponse
            | SourceError::ResponseTooLarge => {
                saw_unavailable = true;
            }
            SourceError::WorkspaceAdminRequired | SourceError::BranchNotFound => {}
        });
        if saw_auth {
            Some(SourceError::Authentication)
        } else if saw_scope {
            Some(SourceError::ScopeDenied)
        } else if saw_rate {
            Some(SourceError::RateLimited)
        } else if saw_pagination {
            Some(SourceError::PaginationGap)
        } else if saw_unavailable {
            Some(SourceError::Unavailable)
        } else {
            None
        }
    }

    /// Names every missing Bitbucket scope observed across all calls in this run.
    pub(crate) fn missing_scopes(&self) -> Vec<String> {
        let mut scopes = std::collections::BTreeSet::new();
        self.visit_failures(|failure| {
            if failure.error == SourceError::ScopeDenied
                && let Some(scope) = &failure.missing_scope
            {
                scopes.insert(scope.clone());
            }
        });
        scopes.into_iter().collect()
    }
}

/// Summary of one check produced during a Bitbucket run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketCheckOutcome)]
pub(crate) struct RecordedCheckOutcome {
    pub(crate) rule_id: String,
    pub(crate) target_id: String,
    pub(crate) target_name: String,
    pub(crate) requested_scope: Vec<String>,
    #[schema(value_type = String)]
    pub(crate) outcome: Outcome,
    pub(crate) description: String,
}

/// Complete receipt of one Bitbucket Cloud run, capable of deterministic offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunReceipt {
    pub(crate) format: String,
    pub(crate) workspace_id: String,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) inputs: RunInputs,
    pub(crate) settings: RecordedRuleSettings,
    pub(crate) missing_scopes: Vec<String>,
    pub(crate) pull_request_receipts: Vec<PullRequestReceipt>,
    pub(crate) not_covered: Vec<NotCoveredEntry>,
    pub(crate) outcomes: Vec<RecordedCheckOutcome>,
}

/// Output of evaluating one Bitbucket Cloud run: contract check results, receipt, and open
/// emergency PRs still awaiting retrospective approval.
pub(crate) struct EvaluatedRun {
    pub(crate) results: Vec<CheckResult>,
    pub(crate) receipt: RunReceipt,
    pub(crate) open_emergency_prs: Vec<PullRequestObserved>,
}

/// Why an offline receipt replay failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayError {
    UnsupportedFormat,
    InvalidSettings,
    OutcomeMismatch,
    PullRequestReceiptMismatch,
    NotCoveredMismatch,
    PortableVerificationFailed,
}

/// Evaluates all 9 Bitbucket Cloud rules against `inputs` and `settings`.
pub(crate) fn evaluate_run(
    workspace_id: &str,
    inputs: RunInputs,
    settings: &RuleSettings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> EvaluatedRun {
    let mut results = Vec::new();
    let mut pr_receipts = Vec::new();
    let mut open_emergency_prs = Vec::new();

    // Index live repositories by normalized UUID.
    let live_by_uuid: BTreeMap<String, &RepositoryInfo> = inputs
        .repositories
        .iter()
        .map(|repo| (normalize_id(&repo.uuid), repo))
        .collect();

    // Index latest manual evidence by (rule_id, normalized target_id).
    let mut manual_by_key: BTreeMap<(&str, String), &ManualEvidenceRecord> = BTreeMap::new();
    for record in &inputs.manual_evidence {
        let key = (record.rule_id.as_str(), normalize_id(&record.target_id));
        manual_by_key
            .entry(key)
            .and_modify(|existing| {
                if (record.recorded_at, record.id) > (existing.recorded_at, existing.id) {
                    *existing = record;
                }
            })
            .or_insert(record);
    }

    // 1. bitbucket-merged-pr-approved (one aggregated check per selected repository)
    for repo_prs in &inputs.merged_pr_repositories {
        let (repo_result, repo_receipts, repo_open_emergencies) = merged_pr::evaluate_repository(
            workspace_id,
            repo_prs,
            &settings.merged_pr,
            started_at,
            finished_at,
        );
        results.push(repo_result);
        pr_receipts.extend(repo_receipts);
        open_emergency_prs.extend(repo_open_emergencies);
    }

    // Selected repositories sorted deterministically by (full_name, uuid) for repo-scoped rules.
    let mut selected_repos: Vec<&StoredRepositoryDecision> = inputs
        .stored_repositories
        .iter()
        .filter(|repo| repo.decision == Some(RepositoryDecision::Selected))
        .collect();
    selected_repos.sort_by(|a, b| {
        (a.full_name.as_str(), a.repository_uuid.as_str())
            .cmp(&(b.full_name.as_str(), b.repository_uuid.as_str()))
    });

    for repo in &selected_repos {
        let norm_uuid = normalize_id(&repo.repository_uuid);
        let live = live_by_uuid.get(&norm_uuid).copied();
        let current_name = live.map_or(repo.full_name.as_str(), |item| item.full_name.as_str());
        let target = Target {
            id: repo.repository_uuid.clone(),
            name: current_name.to_owned(),
        };

        // 2. bitbucket-production-branch-restricted (manual evidence)
        let branch_record = manual_by_key
            .get(&(PRODUCTION_BRANCH_RESTRICTED.id, norm_uuid.clone()))
            .copied();
        results.push(manual::evaluate_manual_rule(
            workspace_id,
            PRODUCTION_BRANCH_RESTRICTED,
            true,
            target.clone(),
            repo.production_branch.as_deref(),
            branch_record,
            &settings.branch_restricted,
            started_at,
            finished_at,
        ));

        // 3. bitbucket-approvals-required-to-merge (manual evidence)
        let approvals_record = manual_by_key
            .get(&(APPROVALS_REQUIRED_TO_MERGE.id, norm_uuid.clone()))
            .copied();
        results.push(manual::evaluate_manual_rule(
            workspace_id,
            APPROVALS_REQUIRED_TO_MERGE,
            true,
            target,
            repo.production_branch.as_deref(),
            approvals_record,
            &settings.approvals_required,
            started_at,
            finished_at,
        ));

        // 8. bitbucket-repository-visibility-approved (automated)
        results.push(workspace::evaluate_repository_visibility(
            workspace_id,
            &repo.repository_uuid,
            current_name,
            live,
            inputs.repositories_failure.as_ref(),
            &settings.repository_visibility,
            started_at,
            finished_at,
        ));
    }

    // 4. bitbucket-workspace-2fa-required (manual evidence, per organisation)
    let ws_2fa_record = manual_by_key
        .get(&(
            WORKSPACE_2FA_REQUIRED.id,
            normalize_id(&inputs.bb_workspace),
        ))
        .copied();
    results.push(manual::evaluate_manual_rule(
        workspace_id,
        WORKSPACE_2FA_REQUIRED,
        false,
        Target {
            id: inputs.bb_workspace.clone(),
            name: inputs.bb_workspace_name.clone(),
        },
        None,
        ws_2fa_record,
        &settings.workspace_2fa,
        started_at,
        finished_at,
    ));

    // 5. bitbucket-members-2fa (automated, per organisation/user)
    results.push(workspace::evaluate_members_2fa(
        workspace_id,
        &inputs.bb_workspace,
        &inputs.bb_workspace_name,
        &inputs.members,
        inputs.members_failure.as_ref(),
        &inputs.repository_permissions,
        inputs.repository_permissions_failure.as_ref(),
        started_at,
        finished_at,
    ));

    // 6. bitbucket-workspace-admins-approved (automated, per organisation)
    results.push(workspace::evaluate_workspace_admins(
        workspace_id,
        &inputs.bb_workspace,
        &inputs.bb_workspace_name,
        &inputs.workspace_permissions,
        inputs.workspace_permissions_failure.as_ref(),
        inputs.member_emails_failure.as_ref(),
        &settings.workspace_admins,
        started_at,
        finished_at,
    ));

    // 7. bitbucket-accounts-linked-to-current-people (automated, using HR roster)
    let latest_roster = if !inputs.hr_roster_conflicts.is_empty() {
        hr_roster::Latest::Multiple(inputs.hr_roster_conflicts.clone())
    } else {
        match inputs.hr_roster.as_ref().map(RecordedHrRoster::as_recorded) {
            Some(recorded) => hr_roster::Latest::One(recorded),
            None => hr_roster::Latest::None,
        }
    };
    results.push(workspace::evaluate_accounts_linked(
        workspace_id,
        &inputs.bb_workspace,
        &inputs.bb_workspace_name,
        &inputs.members,
        inputs.members_failure.as_ref(),
        inputs.member_emails_failure.as_ref(),
        &latest_roster,
        &settings.accounts_linked,
        started_at,
        finished_at,
    ));

    // 9. bitbucket-in-scope-repositories-covered (automated, per organisation)
    let (coverage_result, not_covered) = workspace::evaluate_in_scope_covered(
        workspace_id,
        &inputs.bb_workspace,
        &inputs.bb_workspace_name,
        &inputs.repositories,
        &inputs.stored_repositories,
        inputs.repositories_failure.as_ref(),
        started_at,
        finished_at,
    );
    results.push(coverage_result);

    let outcomes: Vec<RecordedCheckOutcome> = results
        .iter()
        .map(|result| RecordedCheckOutcome {
            rule_id: result.collection().rule.id.to_owned(),
            target_id: result.collection().target.id.clone(),
            target_name: result.collection().target.name.clone(),
            requested_scope: result.collection().run.requested_scope.clone(),
            outcome: result.outcome(),
            description: result.description().to_owned(),
        })
        .collect();

    let missing_scopes = inputs.missing_scopes();
    let receipt = RunReceipt {
        format: RECEIPT_FORMAT.to_owned(),
        workspace_id: workspace_id.to_owned(),
        started_at,
        finished_at,
        inputs,
        settings: settings.recorded(),
        missing_scopes,
        pull_request_receipts: pr_receipts,
        not_covered,
        outcomes,
    };

    EvaluatedRun {
        results,
        receipt,
        open_emergency_prs,
    }
}

impl RunReceipt {
    /// Replays this receipt completely offline, confirming that every check outcome, pull request
    /// receipt, not-covered entry, and portable contract bundle (<= 64 KiB) matches
    /// deterministically.
    pub fn replay(&self) -> Result<Vec<portable::Verification>, ReplayError> {
        if self.format != RECEIPT_FORMAT {
            return Err(ReplayError::UnsupportedFormat);
        }
        let settings = self.settings.to_settings();
        if !settings.conforms() {
            return Err(ReplayError::InvalidSettings);
        }
        let replayed = evaluate_run(
            &self.workspace_id,
            self.inputs.clone(),
            &settings,
            self.started_at,
            self.finished_at,
        );
        if replayed.receipt.outcomes != self.outcomes {
            return Err(ReplayError::OutcomeMismatch);
        }
        let replayed_receipts = &replayed.receipt.pull_request_receipts;
        if replayed_receipts.len() != self.pull_request_receipts.len()
            || !replayed_receipts
                .iter()
                .zip(&self.pull_request_receipts)
                .all(|(replayed, stored)| replayed.matches_stored(stored))
        {
            return Err(ReplayError::PullRequestReceiptMismatch);
        }
        if replayed.receipt.not_covered != self.not_covered {
            return Err(ReplayError::NotCoveredMismatch);
        }
        let mut verifications = Vec::with_capacity(replayed.results.len());
        for result in &replayed.results {
            if !portable::fits(&self.workspace_id, result) {
                return Err(ReplayError::PortableVerificationFailed);
            }
            let bundle = portable::export(&self.workspace_id, result)
                .map_err(|_| ReplayError::PortableVerificationFailed)?;
            let verification = bundle
                .replay_judged(RULES, &JUDGES)
                .map_err(|_| ReplayError::PortableVerificationFailed)?;
            if verification.outcome != result.outcome() {
                return Err(ReplayError::OutcomeMismatch);
            }
            verifications.push(verification);
        }
        Ok(verifications)
    }
}

/// Derives connector health from a Bitbucket run (separate from check outcomes per IAN-82).
///
/// Follows `connector_inventory` contract:
/// - Refused or unreadable credentials record `HealthState::Revoked` with `reason: None`.
/// - Documented non-admin permission limits (`WorkspaceAdminRequired`) do not degrade health or
///   shadow higher-priority failures such as `RateLimited`.
/// - Non-admin failures map by priority (`Authentication > ScopeDenied > RateLimited >
///   PaginationGap > Unavailable`).
pub(crate) fn health(inputs: &RunInputs, failure: Option<RunFailure>) -> HealthChange {
    if matches!(
        failure,
        Some(RunFailure::TokenUnreadable | RunFailure::TokenRefused)
    ) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    match inputs.prioritized_failure() {
        Some(SourceError::Authentication) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(error.coverage_reason()),
        },
        None => match failure {
            Some(RunFailure::ScopeDenied) => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::MissingPermission),
            },
            Some(RunFailure::RateLimited) => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::RateLimit),
            },
            Some(RunFailure::Unavailable) => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
            None | Some(RunFailure::TokenUnreadable | RunFailure::TokenRefused) => HealthChange {
                state: HealthState::Verified,
                reason: None,
            },
        },
    }
}
