//! Automated Bitbucket Cloud workspace, access, visibility, and coverage rules:
//! - `bitbucket-members-2fa`
//! - `bitbucket-workspace-admins-approved`
//! - `bitbucket-accounts-linked-to-current-people`
//! - `bitbucket-repository-visibility-approved`
//! - `bitbucket-in-scope-repositories-covered`

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::merged_pr::{COLLECTOR_VERSION, describe_failure};
use crate::{
    bitbucket::{
        client::{
            CallFailure, RepositoryInfo, RepositoryPermission, SourceError, WorkspaceMember,
            WorkspacePermission,
        },
        constants::{
            SCOPE_REPOSITORY_READ, SCOPE_WORKSPACE_READ, normalize_id, valid_braced_uuid,
            valid_email, valid_immutable_principal_id, valid_repo_name_or_uuid,
        },
    },
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        leavers,
        portable::{self, Judge, Judged},
    },
    hr_roster::{self, MatchKey, Status},
    people_list,
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

const SOURCE_MEMBERS: &str = "Bitbucket Cloud REST 2.0 workspaces/members";
const SOURCE_WS_PERMISSIONS: &str = "Bitbucket Cloud REST 2.0 workspaces/permissions";
const SOURCE_REPO_PERMISSIONS: &str =
    "Bitbucket Cloud REST 2.0 workspaces/permissions/repositories";
const SOURCE_REPOSITORIES: &str = "Bitbucket Cloud REST 2.0 repositories";
const SOURCE_HR_ROSTER: &str = "Open Compliance HR people roster";
const SOURCE_SETTINGS: &str = "Open Compliance test settings";

pub const MEMBERS_2FA: RuleIdentity = RuleIdentity {
    id: "bitbucket-members-2fa",
    version: "bitbucket-members-2fa@1",
    provider: Provider::Bitbucket,
    permissions: &[SCOPE_WORKSPACE_READ, SCOPE_REPOSITORY_READ],
    check_prefix: "bb-members-2fa",
    record_addressed: true,
    title: "Bitbucket workspace members have two-step verification",
    statement: "Every member of the Bitbucket Cloud workspace has Bitbucket Cloud two-step verification enabled (user.has_2fa_enabled reflects Bitbucket-level two-step verification, not Atlassian account two-step verification or Atlassian Guard SAML SSO MFA).",
};

pub const WORKSPACE_ADMINS_APPROVED: RuleIdentity = RuleIdentity {
    id: "bitbucket-workspace-admins-approved",
    version: "bitbucket-workspace-admins-approved@1",
    provider: Provider::Bitbucket,
    permissions: &[SCOPE_WORKSPACE_READ],
    check_prefix: "bb-ws-admins",
    record_addressed: true,
    title: "Bitbucket workspace administrators approved",
    statement: "Only approved people hold workspace administrator (owner) permission on the Bitbucket Cloud workspace.",
};

pub const ACCOUNTS_LINKED_TO_PEOPLE: RuleIdentity = RuleIdentity {
    id: "bitbucket-accounts-linked-to-current-people",
    version: "bitbucket-accounts-linked-to-current-people@1",
    provider: Provider::Bitbucket,
    permissions: &[SCOPE_WORKSPACE_READ],
    check_prefix: "bb-accounts-people",
    record_addressed: true,
    title: "Bitbucket accounts linked to current people",
    statement: "Every Bitbucket Cloud workspace member belongs to a current active person in the connected HR roster or an approved service account.",
};

pub const REPOSITORY_VISIBILITY_APPROVED: RuleIdentity = RuleIdentity {
    id: "bitbucket-repository-visibility-approved",
    version: "bitbucket-repository-visibility-approved@1",
    provider: Provider::Bitbucket,
    permissions: &[SCOPE_REPOSITORY_READ],
    check_prefix: "bb-repo-visibility",
    record_addressed: true,
    title: "Bitbucket repository visibility approved",
    statement: "No selected Bitbucket Cloud repository is public unless approved by the operator.",
};

pub const IN_SCOPE_REPOSITORIES_COVERED: RuleIdentity = RuleIdentity {
    id: "bitbucket-in-scope-repositories-covered",
    version: "bitbucket-in-scope-repositories-covered@1",
    provider: Provider::Bitbucket,
    permissions: &[SCOPE_REPOSITORY_READ],
    check_prefix: "bb-repos-covered",
    record_addressed: true,
    title: "Bitbucket in-scope repositories covered",
    statement: "Every Bitbucket Cloud repository marked in scope is listed for the connector token, and every listed repository is classified as in scope or out of scope.",
};

pub const APPROVED_WORKSPACE_ADMINS: Parameter = Parameter {
    key: "approved_workspace_admins",
    label: "Approved workspace administrators",
    description: "Immutable Bitbucket user UUIDs ({...}), Atlassian account IDs, or verified work email addresses approved to hold workspace administrator (owner) permission. Display names are never matched.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_immutable_principal_id,
    name_hint: "Bitbucket user UUID ({...}), Atlassian account ID, or work email",
    ignore_case: true,
};

pub const APPROVED_SERVICE_ACCOUNTS: Parameter = Parameter {
    key: "approved_service_accounts",
    label: "Approved Bitbucket service accounts",
    description: "Immutable Bitbucket user UUIDs ({...}), Atlassian account IDs, or verified work email addresses approved as non-human service accounts. Display names are never matched.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_immutable_principal_id,
    name_hint: "Bitbucket user UUID ({...}), Atlassian account ID, or work email",
    ignore_case: true,
};

pub const APPROVED_PUBLIC_REPOSITORIES: Parameter = Parameter {
    key: "approved_public_repositories",
    label: "Approved public repositories",
    description: "Full names (workspace/repo) or UUIDs of Bitbucket repositories approved to be public. Any public repository not on this list fails.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_repo_name_or_uuid,
    name_hint: "Bitbucket repository full name (workspace/repo) or UUID",
    ignore_case: true,
};

const WS_ADMIN_PARAMS: [Parameter; 1] = [APPROVED_WORKSPACE_ADMINS];
const SERVICE_ACCOUNT_PARAMS: [Parameter; 1] = [APPROVED_SERVICE_ACCOUNTS];
const PUBLIC_REPO_PARAMS: [Parameter; 1] = [APPROVED_PUBLIC_REPOSITORIES];

pub const WORKSPACE_ADMINS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: WORKSPACE_ADMINS_APPROVED.id,
    parameters: &WS_ADMIN_PARAMS,
};

pub const ACCOUNTS_LINKED_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ACCOUNTS_LINKED_TO_PEOPLE.id,
    parameters: &SERVICE_ACCOUNT_PARAMS,
};

pub const REPOSITORY_VISIBILITY_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: REPOSITORY_VISIBILITY_APPROVED.id,
    parameters: &PUBLIC_REPO_PARAMS,
};

pub const JUDGES: [Judge; 5] = [
    Judge {
        rule_id: MEMBERS_2FA.id,
        rule_version: MEMBERS_2FA.version,
        judge: judge_members_2fa,
    },
    Judge {
        rule_id: WORKSPACE_ADMINS_APPROVED.id,
        rule_version: WORKSPACE_ADMINS_APPROVED.version,
        judge: judge_workspace_admins,
    },
    Judge {
        rule_id: ACCOUNTS_LINKED_TO_PEOPLE.id,
        rule_version: ACCOUNTS_LINKED_TO_PEOPLE.version,
        judge: judge_accounts_linked,
    },
    Judge {
        rule_id: REPOSITORY_VISIBILITY_APPROVED.id,
        rule_version: REPOSITORY_VISIBILITY_APPROVED.version,
        judge: judge_repository_visibility,
    },
    Judge {
        rule_id: IN_SCOPE_REPOSITORIES_COVERED.id,
        rule_version: IN_SCOPE_REPOSITORIES_COVERED.version,
        judge: judge_in_scope_covered,
    },
];

const MEMBERS_2FA_VERSIONS: [RuleVersion; 1] = [RuleVersion {
    version: MEMBERS_2FA.version,
    checks: "Joins workspace members against effective repository permissions to check user.has_2fa_enabled for every member (user.has_2fa_enabled reflects Bitbucket-level two-step verification, not Atlassian account two-step verification or Atlassian Guard SAML SSO MFA). Reading /permissions/repositories requires the connector's dedicated Atlassian account to be a workspace administrator.",
    passes_when: "Both listings completed in full and every workspace member has has_2fa_enabled set to true.",
    fails_when: "Any workspace member has has_2fa_enabled set to false.",
    insufficient_when: "The connector's dedicated Atlassian account is not a workspace administrator (HTTP 403), a scope is missing, either listing stopped early, or any workspace member has no has_2fa_enabled value in repository permissions.",
    ..RuleVersion::BASE
}];

const WORKSPACE_ADMINS_VERSIONS: [RuleVersion; 1] = [RuleVersion {
    version: WORKSPACE_ADMINS_APPROVED.version,
    checks: "Lists workspace permissions and compares every user with permission = owner against the operator's approved workspace administrators list using immutable identifiers (UUID, Atlassian account ID, or verified work email).",
    passes_when: "The listing completed in full, every entry carried a permission value, and every owner matches an immutable identifier on the approved workspace administrators list.",
    fails_when: "Any user holding owner permission does not match an immutable identifier on the approved workspace administrators list.",
    insufficient_when: "The approved workspace administrators list is unset, the connector's dedicated Atlassian account lacks workspace administrator privileges or read:workspace:bitbucket, any entry omitted the permission field, or the listing stopped early.",
    ..RuleVersion::BASE
}];

const ACCOUNTS_LINKED_VERSIONS: [RuleVersion; 1] = [RuleVersion {
    version: ACCOUNTS_LINKED_TO_PEOPLE.version,
    checks: "Matches every Bitbucket workspace member by verified work email (via batched q=user.email IN (...) queries) against the latest complete HR roster recorded in Open Compliance, plus the operator's approved service accounts list (immutable identifiers only).",
    passes_when: "Both listings and HR email correlation completed in full and every workspace member matches a current active person in the HR roster or an approved service account.",
    fails_when: "Any workspace member matches a leaver or non-started person in the HR roster, or matches no person and is not on the operator's approved service accounts list.",
    insufficient_when: "No HR connector has recorded a complete non-empty people roster, Bitbucket email correlation could not complete (for example non-admin 403), an email match is ambiguous, an unmatched member exists while approved service accounts is unset, or the members listing stopped early.",
    ..RuleVersion::BASE
}];

const VISIBILITY_VERSIONS: [RuleVersion; 1] = [RuleVersion {
    version: REPOSITORY_VISIBILITY_APPROVED.version,
    checks: "Reads the is_private field of each selected Bitbucket Cloud repository and compares public repositories against the operator's approved public repositories list.",
    passes_when: "The repository is private, or is public and listed in approved public repositories.",
    fails_when: "The repository is public and not listed in approved public repositories.",
    insufficient_when: "The repository listing could not be read, is_private was omitted, or the repository is public while approved public repositories is unset.",
    ..RuleVersion::BASE
}];

const REPOS_COVERED_VERSIONS: [RuleVersion; 1] = [RuleVersion {
    version: IN_SCOPE_REPOSITORIES_COVERED.version,
    checks: "Compares repositories listed by Bitbucket Cloud against the workspace's selected and out-of-scope decisions, reporting missing selected repositories as 'not listed for this token' and highlighting undecided or renamed repositories.",
    passes_when: "The workspace repository listing completed in full, every selected repository is listed, and every listed repository is classified as selected or out of scope.",
    fails_when: "Any selected repository is not listed for this token, or any listed repository has not been classified.",
    insufficient_when: "The workspace repository listing stopped early or failed.",
    ..RuleVersion::BASE
}];

pub const CATALOG: [CatalogRule; 5] = [
    CatalogRule {
        rule: MEMBERS_2FA,
        resource_scope: "Every member of the connected Bitbucket Cloud workspace.",
        how_to_fix: "Have every workspace member enable Bitbucket Cloud two-step verification under Settings cog > Personal Bitbucket settings > Security > Two-step verification (user.has_2fa_enabled reflects Bitbucket-level two-step verification, not Atlassian account two-step verification or Atlassian Guard SAML SSO MFA), and grant the connector's dedicated Atlassian account workspace administrator role so /permissions/repositories can be read.",
        versions: &MEMBERS_2FA_VERSIONS,
    },
    CatalogRule {
        rule: WORKSPACE_ADMINS_APPROVED,
        resource_scope: "The connected Bitbucket Cloud workspace.",
        how_to_fix: "Remove unnecessary workspace administrator (owner) permissions in Bitbucket Cloud Workspace settings > Access management > User groups, and maintain the approved workspace administrators list (by UUID, Atlassian account ID, or verified work email) on this test's page.",
        versions: &WORKSPACE_ADMINS_VERSIONS,
    },
    CatalogRule {
        rule: ACCOUNTS_LINKED_TO_PEOPLE,
        resource_scope: "Every member of the connected Bitbucket Cloud workspace.",
        how_to_fix: "Choose a source of people (People, Source) so Open Compliance has a current people roster, remove leavers and unknown accounts from the Bitbucket workspace, and list approved non-human service accounts (by UUID, Atlassian account ID, or verified work email) on this test's page.",
        versions: &ACCOUNTS_LINKED_VERSIONS,
    },
    CatalogRule {
        rule: REPOSITORY_VISIBILITY_APPROVED,
        resource_scope: "Each selected Bitbucket Cloud repository.",
        how_to_fix: "Make unapproved public repositories private in Bitbucket Cloud Repository settings -> Repository details -> Access level, or add approved public repositories on this test's page.",
        versions: &VISIBILITY_VERSIONS,
    },
    CatalogRule {
        rule: IN_SCOPE_REPOSITORIES_COVERED,
        resource_scope: "Every repository in the connected Bitbucket Cloud workspace.",
        how_to_fix: "Classify every listed Bitbucket repository as selected (with a confirmed production branch) or out of scope with a reason, and restore token access for any selected repository reported as not listed for this token.",
        versions: &REPOS_COVERED_VERSIONS,
    },
];

/// Operator decision on a Bitbucket Cloud repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BitbucketRepositoryDecision)]
pub enum RepositoryDecision {
    Selected,
    OutOfScope,
}

impl RepositoryDecision {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "selected" => Some(Self::Selected),
            "out_of_scope" => Some(Self::OutOfScope),
            _ => None,
        }
    }
}

/// Stored repository decision read from `bitbucket_repositories`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredRepositoryDecision {
    pub repository_uuid: String,
    pub slug: String,
    pub full_name: String,
    pub main_branch: Option<String>,
    pub production_branch: Option<String>,
    pub is_private: Option<bool>,
    pub accessible: bool,
    pub decision: Option<RepositoryDecision>,
    pub decided_name: Option<String>,
    pub out_of_scope_reason: Option<String>,
}

/// Why a repository appears in the Bitbucket "not covered" list (following GitHub IAN-89).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BitbucketNotCoveredChange)]
pub enum NotCoveredChange {
    /// Listed by Bitbucket Cloud, but no operator decision recorded yet.
    Undecided,
    /// Selected by the operator, but no longer returned by `GET /2.0/repositories/{workspace}`.
    NotListedForToken,
    /// Selected under an earlier full name that changed.
    Renamed,
}

/// One repository requiring operator attention in the "not covered" list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketRepositoryNotCovered)]
pub struct NotCoveredEntry {
    pub repository_uuid: String,
    pub full_name: String,
    pub change: NotCoveredChange,
    #[schema(required = true)]
    pub previous_name: Option<String>,
    pub detail: String,
}

// ============================================================================
// Helper: binary-search observations to fit portable::MAX_BYTES (64 KiB)
// ============================================================================

fn resource(kind: &str, uuid: &str, name: &str) -> Option<FailingResource> {
    if !valid_braced_uuid(uuid) || name.chars().any(char::is_control) {
        return None;
    }
    Some(FailingResource::new(
        format!("{kind}/{}", normalize_id(uuid)),
        name,
    ))
}

// Fit observations separately. A resource list must cover every failure, even
// when the export has room to display only some of the observations.
pub(super) fn named_failures(
    workspace: &str,
    result: CheckResult,
    complete: bool,
    failures: impl IntoIterator<Item = Option<FailingResource>>,
) -> CheckResult {
    if !complete
        || result.outcome() != Outcome::Failed
        || result.collection().coverage.state() != CoverageState::Complete
    {
        return result;
    }
    let resources = failures.into_iter().collect();
    portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
}

pub(super) fn repository_failure(workspace: &str, result: CheckResult) -> CheckResult {
    let target = &result.collection().target;
    let repository = resource("repository", &target.id, &target.name);
    named_failures(workspace, result, true, [repository])
}

/// Minimal replayable judged payload that evaluates to `InsufficientEvidence` if even the
/// smallest trimmed form of a check result cannot fit in one portable export.
fn empty_judged(collection: &Collection) -> serde_json::Value {
    let rule_id = collection.rule.id;
    if rule_id == super::MERGED_PR_APPROVED.id {
        serde_json::json!({
            "repositoryUuid": collection.target.id,
            "repositoryFullName": collection.target.name,
            "productionBranch": null,
            "listingComplete": false,
            "totalPrs": 0,
            "passedCount": 0,
            "failedCount": 0,
            "insufficientCount": 0
        })
    } else if super::MANUAL_RULE_IDS.contains(&rule_id) {
        serde_json::json!({
            "ruleId": rule_id,
            "requiresBranch": rule_id != super::WORKSPACE_2FA_REQUIRED.id,
            "expectedProductionBranch": null,
            "record": null
        })
    } else if rule_id == MEMBERS_2FA.id {
        serde_json::to_value(Members2faJudged {
            total_members: 0,
            enabled_count: 0,
            disabled_count: 0,
            unknown_count: 0,
            extra_disabled_count: 0,
            members_complete: false,
            permissions_complete: false,
        })
        .unwrap_or_default()
    } else if rule_id == WORKSPACE_ADMINS_APPROVED.id {
        serde_json::to_value(WorkspaceAdminsJudged {
            total_entries: 0,
            owner_count: 0,
            approved_owner_count: 0,
            unapproved_owner_count: 0,
            unverified_email_owner_count: 0,
            unknown_permission_count: 0,
            listing_complete: false,
        })
        .unwrap_or_default()
    } else if rule_id == ACCOUNTS_LINKED_TO_PEOPLE.id {
        serde_json::to_value(AccountsLinkedJudged {
            hr_roster_state: HrRosterState::Missing,
            hr_provider: None,
            hr_roster_conflicts: Vec::new(),
            hr_roster_conflict_count: 0,
            hr_conflict_member_count: 0,
            members_complete: false,
            email_lookup_complete: false,
            total_members: 0,
            active_count: 0,
            service_account_count: 0,
            leaver_count: 0,
            not_started_count: 0,
            unmatched_count: 0,
            unmatched_pending_setting_count: 0,
            no_email_count: 0,
            ambiguous_count: 0,
            other_status_count: 0,
        })
        .unwrap_or_default()
    } else if rule_id == REPOSITORY_VISIBILITY_APPROVED.id {
        serde_json::to_value(VisibilityJudged {
            repository_uuid: collection.target.id.clone(),
            full_name: collection.target.name.clone(),
            is_private: None,
            accessible: false,
        })
        .unwrap_or_default()
    } else {
        serde_json::to_value(CoverageJudged {
            listing_complete: false,
            listed_count: 0,
            selected_count: 0,
            out_of_scope_count: 0,
            undecided_count: 0,
            not_listed_for_token_count: 0,
            renamed_count: 0,
        })
        .unwrap_or_default()
    }
}

/// Insufficient-evidence fallback when even the smallest trimmed form cannot fit in one portable
/// export, matching `connector_contract/google_directory.rs`.
fn export_too_large(
    workspace: &str,
    collection: &Collection,
    settings: Option<&Settings>,
) -> CheckResult {
    let mut base = CheckResult::new(
        collection.clone(),
        Outcome::InsufficientEvidence,
        vec![Observation {
            key: "evidence-gap-export-size".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: "The check record could not fit in one portable export even after omitting every optional list, so the check could not be judged for offline replay.".to_owned(),
            source: SOURCE_SETTINGS.to_owned(),
            observed_at: collection.run.finished_at,
        }],
        format!(
            "{} for {} could not fit in one portable export.",
            collection.rule.title, collection.target.name
        ),
    )
    .with_judged(empty_judged(collection));
    if let Some(params) = super::PARAMETERS
        .iter()
        .find(|group| group.rule_id == collection.rule.id)
        .map(|group| group.parameters)
    {
        if let Some(recorded) = settings
            && recorded.conforms(params)
        {
            let with_recorded = base.clone().with_settings(recorded.clone());
            if portable::fits(workspace, &with_recorded) {
                return with_recorded;
            }
        }
        base = base.with_settings(Settings::defaults(params));
    }
    base
}

/// Builds a [`CheckResult`] whose portable export is guaranteed to satisfy [`portable::fits`]
/// (matching `connector_contract/google_directory.rs`), binary-searching `0..=item_observations.len()`
/// directly against `portable::fits` with an `InsufficientEvidence` fallback if even the smallest
/// form cannot fit in one portable export.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_bounded_result(
    workspace: &str,
    collection: Collection,
    evaluated: Outcome,
    summary_observations: Vec<Observation>,
    item_observations: Vec<Observation>,
    description: String,
    judged: serde_json::Value,
    settings: Option<&Settings>,
    undecided: Option<(Vec<&'static str>, Observation)>,
) -> CheckResult {
    let make = |items: &[Observation], truncated: bool| {
        let mut obs = summary_observations.clone();
        obs.extend_from_slice(items);
        if truncated {
            obs.push(Observation {
                key: "items-truncated".to_owned(),
                label: "Additional items omitted for export size".to_owned(),
                detail: format!(
                    "Showing {} of {} detail item(s) to stay within the portable export size limit.",
                    items.len(),
                    item_observations.len()
                ),
                source: SOURCE_SETTINGS.to_owned(),
                observed_at: collection.run.finished_at,
            });
        }
        let mut res = CheckResult::new(collection.clone(), evaluated, obs, description.clone());
        if let Some((keys, note)) = &undecided {
            res = res.undecided_for(keys.iter().copied(), vec![note.clone()]);
        }
        res = res.with_judged(judged.clone());
        if let Some(settings) = settings {
            res = res.with_settings(settings.clone());
        }
        res
    };

    let fullest = make(&item_observations, false);
    if portable::fits(workspace, &fullest) {
        return fullest;
    }

    let smallest = make(&[], !item_observations.is_empty());
    if !portable::fits(workspace, &smallest) {
        // First try trimming the summary observations while keeping the same judged payload and
        // outcome; if that still cannot fit in 64 KiB, fall back unconditionally to
        // InsufficientEvidence matching `google_directory.rs`.
        let minimal_desc: String = description.chars().take(256).collect();
        let mut res = CheckResult::new(
            collection.clone(),
            evaluated,
            vec![Observation {
                key: "export-summary".to_owned(),
                label: "Summary".to_owned(),
                detail: if minimal_desc.is_empty() {
                    "Summary truncated to fit portable export size limit.".to_owned()
                } else {
                    minimal_desc.clone()
                },
                source: SOURCE_SETTINGS.to_owned(),
                observed_at: collection.run.finished_at,
            }],
            minimal_desc,
        );
        if let Some((keys, note)) = &undecided {
            res = res.undecided_for(keys.iter().copied(), vec![note.clone()]);
        }
        res = res.with_judged(judged);
        if let Some(settings) = settings {
            res = res.with_settings(settings.clone());
        }
        if portable::fits(workspace, &res) {
            return res;
        }
        return export_too_large(workspace, &collection, settings);
    }

    // Binary search 0..=item_observations.len() directly against `portable::fits`.
    let (mut lo, mut hi) = (0usize, item_observations.len());
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if portable::fits(
            workspace,
            &make(&item_observations[..mid], mid < item_observations.len()),
        ) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        smallest
    } else {
        make(&item_observations[..lo], lo < item_observations.len())
    }
}

// ============================================================================
// Rule 5: bitbucket-members-2fa
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Member2faState {
    Enabled,
    Disabled,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Members2faJudged {
    total_members: u64,
    enabled_count: u64,
    disabled_count: u64,
    unknown_count: u64,
    extra_disabled_count: u64,
    members_complete: bool,
    permissions_complete: bool,
}

fn evaluate_members_2fa_judged(judged: &Members2faJudged) -> Option<Outcome> {
    let accounted = judged
        .enabled_count
        .checked_add(judged.disabled_count)?
        .checked_add(judged.unknown_count)?;
    if accounted != judged.total_members {
        return None;
    }
    let total_disabled = judged
        .disabled_count
        .checked_add(judged.extra_disabled_count)?;
    if total_disabled > 0 {
        return Some(Outcome::Failed);
    }
    if !judged.members_complete || !judged.permissions_complete || judged.unknown_count > 0 {
        return Some(Outcome::InsufficientEvidence);
    }
    Some(Outcome::Passed)
}

fn judge_members_2fa(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.all().is_empty() {
        return None;
    }
    let payload: Members2faJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    evaluate_members_2fa_judged(&payload)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_members_2fa(
    workspace: &str,
    bb_workspace: &str,
    bb_workspace_name: &str,
    members: &[WorkspaceMember],
    members_failure: Option<&CallFailure>,
    repo_permissions: &[RepositoryPermission],
    repo_permissions_failure: Option<&CallFailure>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let mut coverage = Coverage::complete();
    if let Some(failure) = members_failure {
        coverage = coverage.and(!members.is_empty(), failure.error.coverage_reason());
    }
    if let Some(failure) = repo_permissions_failure {
        coverage = coverage.and(
            !repo_permissions.is_empty(),
            failure.error.coverage_reason(),
        );
    }

    let mut perm_2fa: BTreeMap<String, (Option<String>, Member2faState)> = BTreeMap::new();
    for entry in repo_permissions {
        let key = normalize_id(&entry.user_uuid);
        let state = match entry.has_2fa_enabled {
            Some(true) => Member2faState::Enabled,
            Some(false) => Member2faState::Disabled,
            None => Member2faState::Unknown,
        };
        perm_2fa
            .entry(key)
            .and_modify(|existing| {
                existing.1 = match (existing.1, state) {
                    (Member2faState::Enabled, Member2faState::Enabled) => Member2faState::Enabled,
                    (Member2faState::Disabled, Member2faState::Disabled) => {
                        Member2faState::Disabled
                    }
                    (Member2faState::Unknown, other) | (other, Member2faState::Unknown) => other,
                    _ => Member2faState::Unknown,
                };
            })
            .or_insert_with(|| (entry.display_name.clone(), state));
    }

    let mut unique_members: BTreeMap<String, &WorkspaceMember> = BTreeMap::new();
    for member in members {
        unique_members.insert(normalize_id(&member.uuid), member);
    }

    let mut failures = Vec::new();
    let permissions_known = perm_2fa
        .values()
        .all(|(_, state)| *state != Member2faState::Unknown);
    let mut enabled_count: u64 = 0;
    let mut disabled_count: u64 = 0;
    let mut unknown_count: u64 = 0;
    let mut item_observations = Vec::new();

    for (norm_uuid, member) in &unique_members {
        let label_name = member
            .display_name
            .as_deref()
            .unwrap_or(member.uuid.as_str());
        match perm_2fa.get(norm_uuid).map(|(_, state)| *state) {
            Some(Member2faState::Enabled) => {
                enabled_count = enabled_count.saturating_add(1);
            }
            Some(Member2faState::Disabled) => {
                failures.push(resource("member", norm_uuid, label_name));
                disabled_count = disabled_count.saturating_add(1);
                item_observations.push(Observation {
                    key: format!("member-2fa-off-{norm_uuid}"),
                    label: format!("2SV disabled: {label_name}"),
                    detail: format!(
                        "Workspace member {label_name} ({}) has has_2fa_enabled = false.",
                        member.uuid
                    ),
                    source: SOURCE_REPO_PERMISSIONS.to_owned(),
                    observed_at: finished_at,
                });
            }
            Some(Member2faState::Unknown) | None => {
                unknown_count = unknown_count.saturating_add(1);
                item_observations.push(Observation {
                    key: format!("member-2fa-unknown-{norm_uuid}"),
                    label: format!("2SV status unavailable: {label_name}"),
                    detail: format!(
                        "Workspace member {label_name} ({}) has no has_2fa_enabled value in repository permissions.",
                        member.uuid
                    ),
                    source: SOURCE_REPO_PERMISSIONS.to_owned(),
                    observed_at: finished_at,
                });
            }
        }
    }

    let mut extra_disabled_count: u64 = 0;
    for (norm_uuid, (display_name, state)) in &perm_2fa {
        if *state == Member2faState::Disabled && !unique_members.contains_key(norm_uuid) {
            extra_disabled_count = extra_disabled_count.saturating_add(1);
            let label_name = display_name.as_deref().unwrap_or(norm_uuid.as_str());
            failures.push(resource("member", norm_uuid, label_name));
            item_observations.push(Observation {
                key: format!("perm-2fa-off-{norm_uuid}"),
                label: format!("2SV disabled: {label_name}"),
                detail: format!(
                    "User {label_name} ({norm_uuid}) in repository permissions has has_2fa_enabled = false."
                ),
                source: SOURCE_REPO_PERMISSIONS.to_owned(),
                observed_at: finished_at,
            });
        }
    }

    let payload = Members2faJudged {
        total_members: unique_members.len() as u64,
        enabled_count,
        disabled_count,
        unknown_count,
        extra_disabled_count,
        members_complete: members_failure.is_none(),
        permissions_complete: repo_permissions_failure.is_none(),
    };
    let evaluated = evaluate_members_2fa_judged(&payload).unwrap_or(Outcome::InsufficientEvidence);

    let mut summary = Vec::new();
    if let Some(failure) = members_failure {
        summary.push(Observation {
            key: "members-error".to_owned(),
            label: "Workspace members listing".to_owned(),
            detail: describe_failure(failure),
            source: SOURCE_MEMBERS.to_owned(),
            observed_at: finished_at,
        });
    }
    if let Some(failure) = repo_permissions_failure {
        let detail = if failure.error == SourceError::WorkspaceAdminRequired {
            "Bitbucket Cloud requires the connector's dedicated Atlassian account to be a workspace administrator to read /2.0/workspaces/{workspace}/permissions/repositories (where has_2fa_enabled is returned); grant that dedicated Atlassian account workspace administrator role."
                .to_owned()
        } else {
            describe_failure(failure)
        };
        summary.push(Observation {
            key: "permissions-error".to_owned(),
            label: "Repository permissions listing".to_owned(),
            detail,
            source: SOURCE_REPO_PERMISSIONS.to_owned(),
            observed_at: finished_at,
        });
    }

    let description = match evaluated {
        Outcome::Passed => format!(
            "All {} Bitbucket workspace member(s) in {} have two-step verification enabled.",
            payload.total_members, bb_workspace
        ),
        Outcome::Failed => format!(
            "{} member(s) in Bitbucket workspace {} do not have two-step verification enabled.",
            payload
                .disabled_count
                .saturating_add(payload.extra_disabled_count),
            bb_workspace
        ),
        Outcome::InsufficientEvidence | Outcome::NotApplicable => {
            if repo_permissions_failure
                .is_some_and(|failure| failure.error == SourceError::WorkspaceAdminRequired)
            {
                format!(
                    "Cannot verify member two-step verification for {}: the connector's dedicated Atlassian account must be a workspace administrator to read /permissions/repositories.",
                    bb_workspace
                )
            } else if let Some(failure) = members_failure.or(repo_permissions_failure) {
                format!(
                    "Cannot verify member two-step verification for {}: {}",
                    bb_workspace,
                    describe_failure(failure)
                )
            } else {
                format!(
                    "Two-step verification status could not be verified for {} of {} workspace member(s) in {} (no repository permission entry returned has_2fa_enabled).",
                    payload.unknown_count, payload.total_members, bb_workspace
                )
            }
        }
    };
    summary.push(Observation {
        key: "members-2fa-summary".to_owned(),
        label: "Workspace member 2SV summary".to_owned(),
        detail: format!(
            "Members: {} total ({} enabled, {} disabled, {} unknown).",
            payload.total_members,
            payload.enabled_count,
            payload.disabled_count,
            payload.unknown_count
        ),
        source: SOURCE_REPO_PERMISSIONS.to_owned(),
        observed_at: finished_at,
    });

    let result = build_bounded_result(
        workspace,
        Collection {
            rule: MEMBERS_2FA,
            target: Target {
                id: bb_workspace.to_owned(),
                name: bb_workspace_name.to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![bb_workspace.to_owned()],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        evaluated,
        summary,
        item_observations,
        description,
        serde_json::to_value(&payload).unwrap_or_default(),
        None,
        None,
    );
    named_failures(
        workspace,
        result,
        payload.unknown_count == 0 && permissions_known,
        failures,
    )
}

// ============================================================================
// Rule 6: bitbucket-workspace-admins-approved
// ============================================================================

/// Compact fixed-size judged payload for `bitbucket-workspace-admins-approved` (stays well under
/// `portable::MAX_BYTES` regardless of workspace owner count).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkspaceAdminsJudged {
    total_entries: u64,
    owner_count: u64,
    approved_owner_count: u64,
    unapproved_owner_count: u64,
    #[serde(default)]
    unverified_email_owner_count: u64,
    unknown_permission_count: u64,
    listing_complete: bool,
}

fn principal_in_list(list: &[String], candidates: &[Option<&str>]) -> bool {
    candidates.iter().flatten().any(|candidate| {
        let norm = normalize_id(candidate);
        !norm.is_empty() && list.iter().any(|allowed| normalize_id(allowed) == norm)
    })
}

fn evaluate_workspace_admins_judged(
    payload: &WorkspaceAdminsJudged,
    settings: &Settings,
) -> Option<Outcome> {
    if payload
        .owner_count
        .checked_add(payload.unknown_permission_count)?
        > payload.total_entries
    {
        return None;
    }
    if settings.names(APPROVED_WORKSPACE_ADMINS.key).is_none() {
        if payload.approved_owner_count != 0
            || payload.unapproved_owner_count != 0
            || payload.unverified_email_owner_count != 0
        {
            return None;
        }
        return Some(Outcome::InsufficientEvidence);
    }
    let accounted_owners = payload
        .approved_owner_count
        .checked_add(payload.unapproved_owner_count)?
        .checked_add(payload.unverified_email_owner_count)?;
    if accounted_owners != payload.owner_count {
        return None;
    }
    if payload.unapproved_owner_count > 0 {
        return Some(Outcome::Failed);
    }
    if !payload.listing_complete
        || payload.unknown_permission_count > 0
        || payload.unverified_email_owner_count > 0
    {
        return Some(Outcome::InsufficientEvidence);
    }
    Some(Outcome::Passed)
}

fn judge_workspace_admins(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(WORKSPACE_ADMINS_PARAMETERS.parameters)
    {
        return None;
    }
    let payload: WorkspaceAdminsJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    evaluate_workspace_admins_judged(&payload, &judged.settings)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_workspace_admins(
    workspace: &str,
    bb_workspace: &str,
    bb_workspace_name: &str,
    permissions: &[WorkspacePermission],
    permissions_failure: Option<&CallFailure>,
    member_emails_failure: Option<&CallFailure>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let approved_setting = settings.names(APPROVED_WORKSPACE_ADMINS.key);
    let approved_uses_email = approved_setting
        .as_deref()
        .is_some_and(|list| list.iter().any(|entry| valid_email(entry)));
    let email_failure_for_admins = approved_uses_email
        .then_some(member_emails_failure)
        .flatten();

    let mut coverage = match permissions_failure {
        Some(failure) => {
            Coverage::interrupted(!permissions.is_empty(), failure.error.coverage_reason())
        }
        None => Coverage::complete(),
    };
    if let Some(failure) = email_failure_for_admins {
        coverage = coverage.and(!permissions.is_empty(), failure.error.coverage_reason());
    }

    let mut owners: Vec<&WorkspacePermission> = Vec::new();
    let mut seen_owners: BTreeSet<String> = BTreeSet::new();
    let mut unknown_permission_count: u64 = 0;

    for entry in permissions {
        match entry.permission.as_deref().map(str::trim) {
            Some(perm) if perm.eq_ignore_ascii_case("owner") => {
                let norm = normalize_id(&entry.user_uuid);
                if seen_owners.insert(norm) {
                    owners.push(entry);
                }
            }
            Some(perm) if !perm.is_empty() => {}
            _ => {
                unknown_permission_count = unknown_permission_count.saturating_add(1);
            }
        }
    }
    owners.sort_by(|a, b| a.user_uuid.cmp(&b.user_uuid));

    let mut approved_owner_count: u64 = 0;
    let mut unverified_email_owner_count: u64 = 0;
    let mut unapproved: Vec<&WorkspacePermission> = Vec::new();
    if let Some(approved) = &approved_setting {
        for owner in &owners {
            // Strictly match immutable identifiers only (UUID, Atlassian account_id, verified work
            // email) — NEVER user-mutable display_name.
            if principal_in_list(
                approved,
                &[
                    Some(owner.user_uuid.as_str()),
                    owner.account_id.as_deref(),
                    owner.email.as_deref(),
                ],
            ) {
                approved_owner_count = approved_owner_count.saturating_add(1);
            } else if owner.email.is_none() && email_failure_for_admins.is_some() {
                unverified_email_owner_count = unverified_email_owner_count.saturating_add(1);
            } else {
                unapproved.push(*owner);
            }
        }
    }

    let unapproved_owner_count = unapproved.len() as u64;
    let payload = WorkspaceAdminsJudged {
        total_entries: permissions.len() as u64,
        owner_count: owners.len() as u64,
        approved_owner_count,
        unapproved_owner_count,
        unverified_email_owner_count,
        unknown_permission_count,
        listing_complete: permissions_failure.is_none() && email_failure_for_admins.is_none(),
    };

    let evaluated = evaluate_workspace_admins_judged(&payload, settings)
        .unwrap_or(Outcome::InsufficientEvidence);

    let mut summary = Vec::new();
    if let Some(failure) = permissions_failure {
        let detail = if failure.error == SourceError::WorkspaceAdminRequired {
            "Bitbucket Cloud requires the connector's dedicated Atlassian account to be a workspace administrator to list /2.0/workspaces/{workspace}/permissions."
                .to_owned()
        } else {
            describe_failure(failure)
        };
        summary.push(Observation {
            key: "workspace-permissions-error".to_owned(),
            label: "Workspace permissions listing".to_owned(),
            detail,
            source: SOURCE_WS_PERMISSIONS.to_owned(),
            observed_at: finished_at,
        });
    }
    if let Some(failure) = email_failure_for_admins {
        summary.push(Observation {
            key: "workspace-admin-emails-error".to_owned(),
            label: "Workspace administrator email correlation".to_owned(),
            detail: describe_failure(failure),
            source: SOURCE_MEMBERS.to_owned(),
            observed_at: finished_at,
        });
    }
    summary.push(Observation {
        key: "workspace-admins-summary".to_owned(),
        label: "Workspace administrators".to_owned(),
        detail: format!(
            "Observed {} owner(s) across {} permission entry/entries ({} approved, {} unapproved, {} missing permission field).",
            payload.owner_count,
            payload.total_entries,
            payload.approved_owner_count,
            payload.unapproved_owner_count,
            payload.unknown_permission_count
        ),
        source: SOURCE_WS_PERMISSIONS.to_owned(),
        observed_at: finished_at,
    });

    let mut items = Vec::new();
    let mut failures = Vec::new();
    for owner in &unapproved {
        let name = owner
            .display_name
            .as_deref()
            .unwrap_or(owner.user_uuid.as_str());
        failures.push(resource("member", &owner.user_uuid, name));
        items.push(Observation {
            key: format!("unapproved-admin-{}", normalize_id(&owner.user_uuid)),
            label: format!("Unapproved workspace admin: {name}"),
            detail: format!(
                "{name} ({}) holds workspace owner permission and is not in approved_workspace_admins.",
                owner.user_uuid
            ),
            source: SOURCE_WS_PERMISSIONS.to_owned(),
            observed_at: finished_at,
        });
    }

    let description = match evaluated {
        Outcome::Passed => format!(
            "All {} workspace administrator(s) in {} are on the approved list.",
            payload.owner_count, bb_workspace
        ),
        Outcome::Failed => format!(
            "{} unapproved workspace administrator(s) found in Bitbucket workspace {}.",
            payload.unapproved_owner_count, bb_workspace
        ),
        Outcome::InsufficientEvidence | Outcome::NotApplicable => {
            if approved_setting.is_none() {
                format!(
                    "{} is not set; configure it on this test's page to judge Bitbucket workspace administrators for {}.",
                    APPROVED_WORKSPACE_ADMINS.label, bb_workspace
                )
            } else if permissions_failure
                .is_some_and(|failure| failure.error == SourceError::WorkspaceAdminRequired)
            {
                format!(
                    "Cannot verify workspace administrators for {}: the connector's dedicated Atlassian account must be a workspace administrator to read /permissions.",
                    bb_workspace
                )
            } else if let Some(failure) = permissions_failure.or(email_failure_for_admins) {
                format!(
                    "Cannot verify workspace administrators for {}: {}",
                    bb_workspace,
                    describe_failure(failure)
                )
            } else {
                format!(
                    "{} permission entry/entries in Bitbucket workspace {} omitted the permission level.",
                    payload.unknown_permission_count, bb_workspace
                )
            }
        }
    };

    let undecided = approved_setting.is_none().then(|| {
        (
            vec![APPROVED_WORKSPACE_ADMINS.key],
            Observation {
                key: "setting-missing".to_owned(),
                label: "Setting not set".to_owned(),
                detail: format!(
                    "{} is not set. Set it on this test's page, or confirm none.",
                    APPROVED_WORKSPACE_ADMINS.label
                ),
                source: SOURCE_SETTINGS.to_owned(),
                observed_at: finished_at,
            },
        )
    });

    let result = build_bounded_result(
        workspace,
        Collection {
            rule: WORKSPACE_ADMINS_APPROVED,
            target: Target {
                id: bb_workspace.to_owned(),
                name: bb_workspace_name.to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![bb_workspace.to_owned()],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        evaluated,
        summary,
        items,
        description,
        serde_json::to_value(&payload).unwrap_or_default(),
        Some(settings),
        undecided,
    );
    named_failures(
        workspace,
        result,
        payload.unknown_permission_count == 0,
        failures,
    )
}

// ============================================================================
// Rule 7: bitbucket-accounts-linked-to-current-people
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HrRosterState {
    Missing,
    Incomplete,
    Empty,
    Multiple,
    Ready,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemberHrMatch {
    NoEmail,
    Active,
    Leaver,
    NotStarted,
    Other,
    ConflictingHr,
    Ambiguous,
    Unmatched,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Compact fixed-size judged payload for `bitbucket-accounts-linked-to-current-people`, guaranteed
/// well below `portable::MAX_BYTES` regardless of workspace member count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountsLinkedJudged {
    hr_roster_state: HrRosterState,
    hr_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hr_roster_conflicts: Vec<Provider>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    hr_roster_conflict_count: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    hr_conflict_member_count: u64,
    members_complete: bool,
    email_lookup_complete: bool,
    total_members: u64,
    active_count: u64,
    service_account_count: u64,
    leaver_count: u64,
    not_started_count: u64,
    unmatched_count: u64,
    unmatched_pending_setting_count: u64,
    no_email_count: u64,
    ambiguous_count: u64,
    other_status_count: u64,
}

fn evaluate_accounts_linked_judged(
    payload: &AccountsLinkedJudged,
    settings: &Settings,
) -> Option<Outcome> {
    if !payload.hr_roster_conflicts.is_empty() || payload.hr_roster_state != HrRosterState::Ready {
        return Some(Outcome::InsufficientEvidence);
    }
    if payload.hr_conflict_member_count > 0 && payload.hr_roster_conflict_count == 0 {
        return None;
    }
    let accounted = payload
        .active_count
        .checked_add(payload.service_account_count)?
        .checked_add(payload.leaver_count)?
        .checked_add(payload.not_started_count)?
        .checked_add(payload.unmatched_count)?
        .checked_add(payload.unmatched_pending_setting_count)?
        .checked_add(payload.no_email_count)?
        .checked_add(payload.ambiguous_count)?
        .checked_add(payload.other_status_count)?
        .checked_add(payload.hr_conflict_member_count)?;
    if accounted != payload.total_members {
        return None;
    }
    let service_accounts = settings.names(APPROVED_SERVICE_ACCOUNTS.key);
    if service_accounts.is_none()
        && (payload.service_account_count > 0 || payload.unmatched_count > 0)
    {
        return None;
    }
    if service_accounts.is_some() && payload.unmatched_pending_setting_count > 0 {
        return None;
    }
    if payload.leaver_count > 0 || payload.not_started_count > 0 || payload.unmatched_count > 0 {
        return Some(Outcome::Failed);
    }
    if !payload.members_complete
        || !payload.email_lookup_complete
        || payload.unmatched_pending_setting_count > 0
        || payload.no_email_count > 0
        || payload.ambiguous_count > 0
        || payload.other_status_count > 0
        || payload.hr_roster_conflict_count > 0
        || payload.hr_conflict_member_count > 0
    {
        return Some(Outcome::InsufficientEvidence);
    }
    Some(Outcome::Passed)
}

fn judge_accounts_linked(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(ACCOUNTS_LINKED_PARAMETERS.parameters)
    {
        return None;
    }
    let payload: AccountsLinkedJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    evaluate_accounts_linked_judged(&payload, &judged.settings)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_accounts_linked<'a>(
    workspace: &str,
    bb_workspace: &str,
    bb_workspace_name: &str,
    members: &[WorkspaceMember],
    members_failure: Option<&CallFailure>,
    member_emails_failure: Option<&CallFailure>,
    hr_roster: impl Into<hr_roster::LatestRef<'a>>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let hr_roster = hr_roster.into();
    let single_roster = hr_roster.single();
    let is_multi_hr = single_roster.is_some_and(|recorded| !recorded.roster.sources.is_empty());
    let mut coverage = Coverage::complete();
    if let Some(failure) = members_failure {
        coverage = coverage.and(!members.is_empty(), failure.error.coverage_reason());
    }
    if let Some(failure) = member_emails_failure {
        coverage = coverage.and(!members.is_empty(), failure.error.coverage_reason());
    }

    let (hr_roster_state, hr_provider, hr_roster_conflicts) = match hr_roster {
        hr_roster::LatestRef::None => (HrRosterState::Missing, None, Vec::new()),
        hr_roster::LatestRef::Multiple(providers) => {
            (HrRosterState::Multiple, None, providers.to_vec())
        }
        hr_roster::LatestRef::One(recorded) if !recorded.roster.complete => (
            HrRosterState::Incomplete,
            Some(recorded.source_slugs()),
            Vec::new(),
        ),
        hr_roster::LatestRef::One(recorded)
            if recorded.roster.people.is_empty() && recorded.roster.conflicts.is_empty() =>
        {
            (
                HrRosterState::Empty,
                Some(recorded.source_slugs()),
                Vec::new(),
            )
        }
        hr_roster::LatestRef::One(recorded) => (
            HrRosterState::Ready,
            Some(recorded.source_slugs()),
            Vec::new(),
        ),
    };
    if !single_roster.is_some_and(|recorded| recorded.roster.complete) {
        coverage = coverage.and(false, leavers::missing_roster_reason(hr_roster));
    }
    let hr_roster_conflict_count: u64 = single_roster
        .filter(|recorded| recorded.roster.complete)
        .map_or(0, |recorded| recorded.roster.conflicts.len() as u64);
    let hr_source_label = single_roster.map(hr_roster::Recorded::source_label);

    let mut unique_members: BTreeMap<String, &WorkspaceMember> = BTreeMap::new();
    for member in members {
        unique_members.insert(normalize_id(&member.uuid), member);
    }

    let hr_has_any_email = single_roster.is_some_and(|recorded| {
        recorded.roster.people.iter().any(|person| {
            person
                .key(MatchKey::WorkEmail)
                .is_some_and(|email| valid_email(&email))
        }) || recorded
            .roster
            .conflicts
            .iter()
            .any(|conflict| valid_email(&normalize_id(&conflict.work_email)))
    });
    let email_lookup_complete = member_emails_failure.is_none()
        && (hr_roster_state != HrRosterState::Ready || hr_has_any_email);

    let service_accounts = settings.names(APPROVED_SERVICE_ACCOUNTS.key);
    let mut active_count: u64 = 0;
    let mut service_account_count: u64 = 0;
    let mut leaver_count: u64 = 0;
    let mut not_started_count: u64 = 0;
    let mut unmatched_count: u64 = 0;
    let mut unmatched_pending_setting_count: u64 = 0;
    let mut no_email_count: u64 = 0;
    let mut ambiguous_count: u64 = 0;
    let mut other_status_count: u64 = 0;
    let mut hr_conflict_member_count: u64 = 0;
    let mut failures = Vec::new();
    let mut flagged: Vec<(String, String, String, String)> = Vec::new();
    let mut active_items: Vec<(String, String, String, String)> = Vec::new();

    if hr_roster_state == HrRosterState::Ready {
        for (norm_uuid, member) in &unique_members {
            let label_name = member
                .display_name
                .as_deref()
                .or(member.email.as_deref())
                .unwrap_or(member.uuid.as_str());

            let (hr_match, matched_person_id, matched_person_source) =
                match (single_roster, member.email.as_deref()) {
                    (Some(recorded), Some(email)) => {
                        let norm_email = normalize_id(email);
                        let matches: Vec<&hr_roster::Person> = recorded
                            .roster
                            .people
                            .iter()
                            .filter(|person| {
                                person.key(MatchKey::WorkEmail).as_deref()
                                    == Some(norm_email.as_str())
                            })
                            .collect();
                        match matches.as_slice() {
                            [] => {
                                if recorded.roster.conflicts.iter().any(|conflict| {
                                    normalize_id(&conflict.work_email) == norm_email
                                }) {
                                    (MemberHrMatch::ConflictingHr, None, None)
                                } else {
                                    (MemberHrMatch::Unmatched, None, None)
                                }
                            }
                            [person] => {
                                let state = match person.status {
                                    Status::Active => MemberHrMatch::Active,
                                    Status::Leaver => MemberHrMatch::Leaver,
                                    Status::NotStarted => MemberHrMatch::NotStarted,
                                    Status::Other => MemberHrMatch::Other,
                                };
                                (
                                    state,
                                    Some(person.id.clone()),
                                    Some(person.source_label(recorded.provider)),
                                )
                            }
                            _ => (MemberHrMatch::Ambiguous, None, None),
                        }
                    }
                    // When batched `q=user.email IN (<HR roster emails>)` completed cleanly, any
                    // member returned without an email does not match any email in the HR roster.
                    (_, None) if email_lookup_complete => (MemberHrMatch::Unmatched, None, None),
                    (_, None) => (MemberHrMatch::NoEmail, None, None),
                    (None, Some(_)) => (MemberHrMatch::Unmatched, None, None),
                };

            let person_source = matched_person_source
                .as_deref()
                .or(hr_source_label.as_deref())
                .unwrap_or("HR roster");

            // HR Leaver / NotStarted / ConflictingHr checks run BEFORE approved_service_accounts so
            // a terminated or conflicting employee can never be bypassed through the service-account list.
            if matches!(
                hr_match,
                MemberHrMatch::Leaver | MemberHrMatch::NotStarted | MemberHrMatch::ConflictingHr
            ) {
                match hr_match {
                    MemberHrMatch::Leaver => {
                        leaver_count = leaver_count.saturating_add(1);
                        failures.push(resource("member", norm_uuid, label_name));
                        let (detail, source) = if is_multi_hr {
                            (
                                format!(
                                    "Bitbucket member {label_name} ({}) matches HR leaver {} (from {person_source}).",
                                    member.uuid,
                                    matched_person_id.as_deref().unwrap_or("unknown")
                                ),
                                format!("{SOURCE_MEMBERS}; {person_source} people roster"),
                            )
                        } else {
                            (
                                format!(
                                    "Bitbucket member {label_name} ({}) matches HR leaver {}.",
                                    member.uuid,
                                    matched_person_id.as_deref().unwrap_or("unknown")
                                ),
                                SOURCE_MEMBERS.to_owned(),
                            )
                        };
                        flagged.push((
                            format!("leaver-{norm_uuid}"),
                            format!("Leaver account: {label_name}"),
                            detail,
                            source,
                        ));
                    }
                    MemberHrMatch::NotStarted => {
                        not_started_count = not_started_count.saturating_add(1);
                        failures.push(resource("member", norm_uuid, label_name));
                        let (detail, source) = if is_multi_hr {
                            (
                                format!(
                                    "Bitbucket member {label_name} ({}) matches HR person {} (from {person_source}) who has not started.",
                                    member.uuid,
                                    matched_person_id.as_deref().unwrap_or("unknown")
                                ),
                                format!("{SOURCE_MEMBERS}; {person_source} people roster"),
                            )
                        } else {
                            (
                                format!(
                                    "Bitbucket member {label_name} ({}) matches HR person {} who has not started.",
                                    member.uuid,
                                    matched_person_id.as_deref().unwrap_or("unknown")
                                ),
                                SOURCE_MEMBERS.to_owned(),
                            )
                        };
                        flagged.push((
                            format!("not-started-{norm_uuid}"),
                            format!("Not-started person account: {label_name}"),
                            detail,
                            source,
                        ));
                    }
                    MemberHrMatch::ConflictingHr => {
                        hr_conflict_member_count = hr_conflict_member_count.saturating_add(1);
                        flagged.push((
                            format!("hr-conflict-member-{norm_uuid}"),
                            format!("Conflicting HR record: {label_name}"),
                            format!(
                                "Bitbucket member {label_name} ({}) matches conflicting HR records across connected HR sources.",
                                member.uuid,
                            ),
                            SOURCE_HR_ROSTER.to_owned(),
                        ));
                    }
                    _ => {}
                }
                continue;
            }

            // Approved service accounts match strictly on immutable identifiers (UUID, Atlassian
            // account_id, or verified work email) — NEVER user-mutable display_name.
            let is_approved_service = service_accounts.as_deref().is_some_and(|list| {
                principal_in_list(
                    list,
                    &[
                        Some(member.uuid.as_str()),
                        member.account_id.as_deref(),
                        member.email.as_deref(),
                    ],
                )
            });
            if is_approved_service {
                service_account_count = service_account_count.saturating_add(1);
                continue;
            }

            match hr_match {
                MemberHrMatch::Active => {
                    active_count = active_count.saturating_add(1);
                    if is_multi_hr {
                        active_items.push((
                            format!("active-{norm_uuid}"),
                            format!("Active person: {label_name}"),
                            format!(
                                "Bitbucket member {label_name} ({}) matches active HR person {} (from {person_source}).",
                                member.uuid,
                                matched_person_id.as_deref().unwrap_or("unknown")
                            ),
                            format!("{SOURCE_MEMBERS}; {person_source} people roster"),
                        ));
                    }
                }
                MemberHrMatch::Unmatched => {
                    if service_accounts.is_none() {
                        unmatched_pending_setting_count =
                            unmatched_pending_setting_count.saturating_add(1);
                        flagged.push((
                            format!("unmatched-pending-{norm_uuid}"),
                            format!("Unmatched account (service account list unset): {label_name}"),
                            format!(
                                "Bitbucket member {label_name} ({}) does not match the HR roster; set approved_service_accounts to classify it.",
                                member.uuid
                            ),
                            SOURCE_MEMBERS.to_owned(),
                        ));
                    } else {
                        unmatched_count = unmatched_count.saturating_add(1);
                        failures.push(resource("member", norm_uuid, label_name));
                        flagged.push((
                            format!("unmatched-{norm_uuid}"),
                            format!("Unmatched account: {label_name}"),
                            format!(
                                "Bitbucket member {label_name} ({}) matches no current person in the HR roster and is not an approved service account.",
                                member.uuid
                            ),
                            SOURCE_MEMBERS.to_owned(),
                        ));
                    }
                }
                MemberHrMatch::NoEmail => {
                    no_email_count = no_email_count.saturating_add(1);
                    flagged.push((
                        format!("no-email-{norm_uuid}"),
                        format!("No email returned: {label_name}"),
                        format!(
                            "Bitbucket Cloud did not expose an email address for member {label_name} ({}) and it is not listed as an approved service account.",
                            member.uuid
                        ),
                        SOURCE_MEMBERS.to_owned(),
                    ));
                }
                MemberHrMatch::Ambiguous => {
                    ambiguous_count = ambiguous_count.saturating_add(1);
                    flagged.push((
                        format!("ambiguous-{norm_uuid}"),
                        format!("Ambiguous HR match: {label_name}"),
                        format!(
                            "Multiple HR roster records share the work email of Bitbucket member {label_name} ({}).",
                            member.uuid
                        ),
                        if is_multi_hr {
                            SOURCE_HR_ROSTER.to_owned()
                        } else {
                            SOURCE_MEMBERS.to_owned()
                        },
                    ));
                }
                MemberHrMatch::Other => {
                    other_status_count = other_status_count.saturating_add(1);
                    let (detail, source) = if is_multi_hr {
                        (
                            format!(
                                "Bitbucket member {label_name} ({}) matched HR person {} (from {person_source}) with an unmapped status.",
                                member.uuid,
                                matched_person_id.as_deref().unwrap_or("unknown")
                            ),
                            format!("{SOURCE_MEMBERS}; {person_source} people roster"),
                        )
                    } else {
                        (
                            format!(
                                "Bitbucket member {label_name} ({}) matched HR person {} with an unmapped status.",
                                member.uuid,
                                matched_person_id.as_deref().unwrap_or("unknown")
                            ),
                            SOURCE_MEMBERS.to_owned(),
                        )
                    };
                    flagged.push((
                        format!("other-status-{norm_uuid}"),
                        format!("Unmapped HR status: {label_name}"),
                        detail,
                        source,
                    ));
                }
                MemberHrMatch::Leaver
                | MemberHrMatch::NotStarted
                | MemberHrMatch::ConflictingHr => {}
            }
        }
    }

    let payload = AccountsLinkedJudged {
        hr_roster_state,
        hr_provider: hr_provider.clone(),
        hr_roster_conflicts,
        hr_roster_conflict_count,
        hr_conflict_member_count,
        members_complete: members_failure.is_none(),
        email_lookup_complete,
        total_members: unique_members.len() as u64,
        active_count,
        service_account_count,
        leaver_count,
        not_started_count,
        unmatched_count,
        unmatched_pending_setting_count,
        no_email_count,
        ambiguous_count,
        other_status_count,
    };

    let outcome = evaluate_accounts_linked_judged(&payload, settings)
        .unwrap_or(Outcome::InsufficientEvidence);

    let mut summary = Vec::new();
    if let Some(failure) = members_failure {
        summary.push(Observation {
            key: "members-error".to_owned(),
            label: "Workspace members listing".to_owned(),
            detail: describe_failure(failure),
            source: SOURCE_MEMBERS.to_owned(),
            observed_at: finished_at,
        });
    }
    if let Some(failure) = member_emails_failure {
        let detail = if failure.error == SourceError::WorkspaceAdminRequired {
            "Bitbucket Cloud requires the connector's dedicated Atlassian account to be a workspace administrator (or workspace access token) to correlate member emails via q=user.email IN (...)."
                .to_owned()
        } else {
            describe_failure(failure)
        };
        summary.push(Observation {
            key: "member-emails-error".to_owned(),
            label: "Workspace member email correlation".to_owned(),
            detail,
            source: SOURCE_MEMBERS.to_owned(),
            observed_at: finished_at,
        });
    }

    let display_source = if is_multi_hr {
        hr_source_label
            .as_deref()
            .or(hr_provider.as_deref())
            .unwrap_or("HR connector")
    } else {
        match hr_provider.as_deref() {
            Some(slug) if slug == people_list::PROVIDER.as_str() => people_list::SOURCE_NAME,
            Some(slug) => slug,
            None => "HR connector",
        }
    };
    let hr_detail = match hr_roster_state {
        HrRosterState::Missing => "This workspace has no people list, so Bitbucket members cannot be matched to current people. Choose a source of people under People, Source.".to_owned(),
        HrRosterState::Multiple => hr_roster::multiple_sources_detail(&payload.hr_roster_conflicts),
        HrRosterState::Incomplete => single_roster
            .filter(|recorded| !recorded.roster.sources.is_empty())
            .map(hr_roster::incomplete_roster_detail)
            .unwrap_or_else(|| {
                format!(
                    "Latest HR roster from {display_source} was not read in full; accounts cannot be judged against a partial roster."
                )
            }),
        HrRosterState::Empty => format!(
            "Latest HR roster from {display_source} contains no people."
        ),
        HrRosterState::Ready => {
            let undecided_members = payload
                .unmatched_pending_setting_count
                .saturating_add(payload.no_email_count)
                .saturating_add(payload.ambiguous_count)
                .saturating_add(payload.other_status_count)
                .saturating_add(payload.hr_conflict_member_count);
            if payload.hr_roster_conflict_count > 0 {
                format!(
                    "Matched {} workspace member(s) against complete HR roster from {display_source} ({} active, {} approved service account(s), {} leaver(s), {} not started, {} unmatched, {undecided_members} pending/unidentified/ambiguous/other, {} conflicting HR record(s)).",
                    payload.total_members,
                    payload.active_count,
                    payload.service_account_count,
                    payload.leaver_count,
                    payload.not_started_count,
                    payload.unmatched_count,
                    payload.hr_roster_conflict_count,
                )
            } else {
                format!(
                    "Matched {} workspace member(s) against complete HR roster from {display_source} ({} active, {} approved service account(s), {} leaver(s), {} not started, {} unmatched, {undecided_members} pending/unidentified/ambiguous/other).",
                    payload.total_members,
                    payload.active_count,
                    payload.service_account_count,
                    payload.leaver_count,
                    payload.not_started_count,
                    payload.unmatched_count,
                )
            }
        }
    };
    summary.push(Observation {
        key: "hr-roster-linkage".to_owned(),
        label: "HR people roster linkage".to_owned(),
        detail: hr_detail.clone(),
        source: SOURCE_HR_ROSTER.to_owned(),
        observed_at: finished_at,
    });

    let mut items: Vec<Observation> = flagged
        .into_iter()
        .map(|(key, label, detail, source)| Observation {
            key,
            label,
            detail,
            source,
            observed_at: finished_at,
        })
        .collect();
    if let Some(recorded) = single_roster.filter(|recorded| recorded.roster.complete) {
        items.extend(hr_roster::conflict_observations(
            &recorded.roster.conflicts,
            finished_at,
        ));
    }
    items.extend(
        active_items
            .into_iter()
            .map(|(key, label, detail, source)| Observation {
                key,
                label,
                detail,
                source,
                observed_at: finished_at,
            }),
    );

    let description = match outcome {
        Outcome::Passed => format!(
            "All {} Bitbucket workspace member(s) in {} belong to current active people or approved service accounts.",
            payload.total_members, bb_workspace
        ),
        Outcome::Failed => format!(
            "Bitbucket workspace {} has accounts not belonging to current active people ({} leaver(s), {} not started, {} unmatched).",
            bb_workspace, payload.leaver_count, payload.not_started_count, payload.unmatched_count
        ),
        Outcome::InsufficientEvidence | Outcome::NotApplicable => {
            if member_emails_failure
                .is_some_and(|failure| failure.error == SourceError::WorkspaceAdminRequired)
            {
                format!(
                    "Cannot verify Bitbucket workspace member emails for {}: the connector's dedicated Atlassian account must be a workspace administrator to query /members with q=user.email IN (...).",
                    bb_workspace
                )
            } else {
                hr_detail
            }
        }
    };

    let undecided = (outcome == Outcome::InsufficientEvidence
        && payload.unmatched_pending_setting_count > 0)
        .then(|| {
            (
                vec![APPROVED_SERVICE_ACCOUNTS.key],
                Observation {
                    key: "setting-missing".to_owned(),
                    label: "Setting not set".to_owned(),
                    detail: format!(
                        "{} is not set and unmatched Bitbucket accounts were found. Set it on this test's page, or confirm none.",
                        APPROVED_SERVICE_ACCOUNTS.label
                    ),
                    source: SOURCE_SETTINGS.to_owned(),
                    observed_at: finished_at,
                },
            )
        });

    let result = build_bounded_result(
        workspace,
        Collection {
            rule: ACCOUNTS_LINKED_TO_PEOPLE,
            target: Target {
                id: bb_workspace.to_owned(),
                name: bb_workspace_name.to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![bb_workspace.to_owned()],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        outcome,
        summary,
        items,
        description,
        serde_json::to_value(&payload).unwrap_or_default(),
        Some(settings),
        undecided,
    );
    let complete = payload.members_complete
        && payload.email_lookup_complete
        && payload.unmatched_pending_setting_count == 0
        && payload.no_email_count == 0
        && payload.ambiguous_count == 0
        && payload.other_status_count == 0
        && payload.hr_roster_conflict_count == 0
        && payload.hr_conflict_member_count == 0;
    named_failures(workspace, result, complete, failures)
}

// ============================================================================
// Rule 8: bitbucket-repository-visibility-approved
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VisibilityJudged {
    repository_uuid: String,
    full_name: String,
    is_private: Option<bool>,
    accessible: bool,
}

fn evaluate_visibility_judged(payload: &VisibilityJudged, settings: &Settings) -> Outcome {
    if !payload.accessible {
        return Outcome::InsufficientEvidence;
    }
    match payload.is_private {
        Some(true) => Outcome::Passed,
        Some(false) => match settings.names(APPROVED_PUBLIC_REPOSITORIES.key) {
            None => Outcome::InsufficientEvidence,
            Some(names)
                if principal_in_list(
                    &names,
                    &[
                        Some(payload.full_name.as_str()),
                        Some(payload.repository_uuid.as_str()),
                    ],
                ) =>
            {
                Outcome::Passed
            }
            Some(_) => Outcome::Failed,
        },
        None => Outcome::InsufficientEvidence,
    }
}

fn judge_repository_visibility(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(REPOSITORY_VISIBILITY_PARAMETERS.parameters)
    {
        return None;
    }
    let payload: VisibilityJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    if !valid_repo_name_or_uuid(&payload.full_name) {
        return None;
    }
    Some(evaluate_visibility_judged(&payload, &judged.settings))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_repository_visibility(
    workspace: &str,
    repository_uuid: &str,
    full_name: &str,
    observed: Option<&RepositoryInfo>,
    listing_failure: Option<&CallFailure>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (coverage, is_private, accessible, visibility_detail) = match (observed, listing_failure) {
        (Some(repo), _) => match repo.is_private {
            Some(true) => (
                Coverage::complete(),
                Some(true),
                true,
                format!("Repository {} is private.", repo.full_name),
            ),
            Some(false) => (
                Coverage::complete(),
                Some(false),
                true,
                format!("Repository {} is public.", repo.full_name),
            ),
            None => (
                Coverage::interrupted(true, CoverageReason::NotStated),
                None,
                true,
                format!(
                    "Bitbucket did not return is_private for {}.",
                    repo.full_name
                ),
            ),
        },
        (None, Some(failure)) => (
            Coverage::interrupted(false, failure.error.coverage_reason()),
            None,
            false,
            format!(
                "Repository {full_name} visibility could not be read: {}",
                describe_failure(failure)
            ),
        ),
        (None, None) => (
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            None,
            false,
            format!("Repository {full_name} was not listed for this token."),
        ),
    };

    let current_name = observed.map_or(full_name, |repo| repo.full_name.as_str());
    let payload = VisibilityJudged {
        repository_uuid: repository_uuid.to_owned(),
        full_name: current_name.to_owned(),
        is_private,
        accessible,
    };
    let evaluated = evaluate_visibility_judged(&payload, settings);
    let approved_list = settings.names(APPROVED_PUBLIC_REPOSITORIES.key);
    let summary = vec![Observation {
        key: "visibility".to_owned(),
        label: "Repository visibility".to_owned(),
        detail: visibility_detail.clone(),
        source: SOURCE_REPOSITORIES.to_owned(),
        observed_at: finished_at,
    }];
    let mut items = Vec::new();
    if is_private == Some(false)
        && let Some(names) = &approved_list
    {
        let on_list = principal_in_list(names, &[Some(current_name), Some(repository_uuid)]);
        items.push(Observation {
            key: "approved-public".to_owned(),
            label: "Approved to be public".to_owned(),
            detail: if on_list {
                format!("{current_name} is on the approved public repositories list.")
            } else {
                format!(
                    "{current_name} is public and not on the approved public repositories list."
                )
            },
            source: SOURCE_SETTINGS.to_owned(),
            observed_at: finished_at,
        });
    }

    let description = match evaluated {
        Outcome::Passed if is_private == Some(true) => {
            format!("Bitbucket repository {current_name} is private.")
        }
        Outcome::Passed => {
            format!("Bitbucket repository {current_name} is public and approved.")
        }
        Outcome::Failed => {
            format!("Bitbucket repository {current_name} is public without approval.")
        }
        Outcome::InsufficientEvidence | Outcome::NotApplicable => {
            if is_private == Some(false) && approved_list.is_none() {
                format!(
                    "{} is not set and {current_name} is public; set it on this test's page or confirm none.",
                    APPROVED_PUBLIC_REPOSITORIES.label
                )
            } else {
                visibility_detail
            }
        }
    };

    let undecided = (is_private == Some(false) && approved_list.is_none()).then(|| {
        (
            vec![APPROVED_PUBLIC_REPOSITORIES.key],
            Observation {
                key: "setting-missing".to_owned(),
                label: "Setting not set".to_owned(),
                detail: format!(
                    "{} is not set, and the verdict depends on it: {current_name} is public. Set it on this test's page, or confirm none.",
                    APPROVED_PUBLIC_REPOSITORIES.label
                ),
                source: SOURCE_SETTINGS.to_owned(),
                observed_at: finished_at,
            },
        )
    });

    let result = build_bounded_result(
        workspace,
        Collection {
            rule: REPOSITORY_VISIBILITY_APPROVED,
            target: Target {
                id: repository_uuid.to_owned(),
                name: current_name.to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![current_name.to_owned()],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        evaluated,
        summary,
        items,
        description,
        serde_json::to_value(&payload).unwrap_or_default(),
        Some(settings),
        undecided,
    );
    if listing_failure.is_some() {
        return result;
    }
    repository_failure(workspace, result)
}

// ============================================================================
// Rule 9: bitbucket-in-scope-repositories-covered
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoverageJudged {
    listing_complete: bool,
    listed_count: u64,
    selected_count: u64,
    out_of_scope_count: u64,
    undecided_count: u64,
    not_listed_for_token_count: u64,
    renamed_count: u64,
}

fn evaluate_coverage_judged(payload: &CoverageJudged) -> Option<Outcome> {
    if !payload.listing_complete {
        return Some(Outcome::InsufficientEvidence);
    }
    let _total_attention = payload
        .undecided_count
        .checked_add(payload.not_listed_for_token_count)?
        .checked_add(payload.renamed_count)?;
    if payload.not_listed_for_token_count > payload.selected_count {
        return None;
    }
    if payload.undecided_count > payload.listed_count {
        return None;
    }
    if payload.not_listed_for_token_count > 0 || payload.undecided_count > 0 {
        return Some(Outcome::Failed);
    }
    Some(Outcome::Passed)
}

fn judge_in_scope_covered(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.all().is_empty() {
        return None;
    }
    let payload: CoverageJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    evaluate_coverage_judged(&payload)
}

/// Computes the Bitbucket "not covered" list from the live repository listing and stored
/// decisions (following GitHub IAN-89).
pub(crate) fn compute_not_covered(
    listed: &[RepositoryInfo],
    stored: &[StoredRepositoryDecision],
    listing_complete: bool,
) -> Vec<NotCoveredEntry> {
    let listed_by_uuid: BTreeMap<String, &RepositoryInfo> = listed
        .iter()
        .map(|repo| (normalize_id(&repo.uuid), repo))
        .collect();
    let stored_by_uuid: BTreeMap<String, &StoredRepositoryDecision> = stored
        .iter()
        .map(|repo| (normalize_id(&repo.repository_uuid), repo))
        .collect();

    let mut not_covered = Vec::new();
    for (norm_uuid, repo) in &listed_by_uuid {
        match stored_by_uuid.get(norm_uuid) {
            None => {
                not_covered.push(NotCoveredEntry {
                    repository_uuid: repo.uuid.clone(),
                    full_name: repo.full_name.clone(),
                    change: NotCoveredChange::Undecided,
                    previous_name: None,
                    detail: format!(
                        "{} is listed by Bitbucket Cloud and has not been classified as selected or out of scope.",
                        repo.full_name
                    ),
                });
            }
            Some(decision) if decision.decision.is_none() => {
                not_covered.push(NotCoveredEntry {
                    repository_uuid: repo.uuid.clone(),
                    full_name: repo.full_name.clone(),
                    change: NotCoveredChange::Undecided,
                    previous_name: None,
                    detail: format!(
                        "{} is listed by Bitbucket Cloud and has not been classified as selected or out of scope.",
                        repo.full_name
                    ),
                });
            }
            Some(decision) if decision.decision == Some(RepositoryDecision::Selected) => {
                if let Some(decided_name) = decision.decided_name.as_deref()
                    && !decided_name.eq_ignore_ascii_case(&repo.full_name)
                {
                    not_covered.push(NotCoveredEntry {
                        repository_uuid: repo.uuid.clone(),
                        full_name: repo.full_name.clone(),
                        change: NotCoveredChange::Renamed,
                        previous_name: Some(decided_name.to_owned()),
                        detail: format!(
                            "Selected repository {} was renamed from {decided_name}.",
                            repo.full_name
                        ),
                    });
                }
            }
            Some(_) => {}
        }
    }

    if listing_complete {
        for (norm_uuid, decision) in &stored_by_uuid {
            if decision.decision == Some(RepositoryDecision::Selected)
                && !listed_by_uuid.contains_key(norm_uuid)
            {
                not_covered.push(NotCoveredEntry {
                    repository_uuid: decision.repository_uuid.clone(),
                    full_name: decision.full_name.clone(),
                    change: NotCoveredChange::NotListedForToken,
                    previous_name: None,
                    detail: format!(
                        "Selected repository {} is not listed for this token.",
                        decision.full_name
                    ),
                });
            }
        }
    }

    not_covered.sort_by(|a, b| {
        (a.change, a.full_name.as_str(), a.repository_uuid.as_str()).cmp(&(
            b.change,
            b.full_name.as_str(),
            b.repository_uuid.as_str(),
        ))
    });
    not_covered
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_in_scope_covered(
    workspace: &str,
    bb_workspace: &str,
    bb_workspace_name: &str,
    listed: &[RepositoryInfo],
    stored: &[StoredRepositoryDecision],
    listing_failure: Option<&CallFailure>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (CheckResult, Vec<NotCoveredEntry>) {
    let listing_complete = listing_failure.is_none();
    let coverage = match listing_failure {
        Some(failure) => Coverage::interrupted(!listed.is_empty(), failure.error.coverage_reason()),
        None => Coverage::complete(),
    };

    let not_covered = compute_not_covered(listed, stored, listing_complete);
    let selected_count = stored
        .iter()
        .filter(|repo| repo.decision == Some(RepositoryDecision::Selected))
        .count() as u64;
    let out_of_scope_count = stored
        .iter()
        .filter(|repo| repo.decision == Some(RepositoryDecision::OutOfScope))
        .count() as u64;
    let undecided_count = not_covered
        .iter()
        .filter(|entry| entry.change == NotCoveredChange::Undecided)
        .count() as u64;
    let not_listed_for_token_count = not_covered
        .iter()
        .filter(|entry| entry.change == NotCoveredChange::NotListedForToken)
        .count() as u64;
    let renamed_count = not_covered
        .iter()
        .filter(|entry| entry.change == NotCoveredChange::Renamed)
        .count() as u64;

    let payload = CoverageJudged {
        listing_complete,
        listed_count: listed.len() as u64,
        selected_count,
        out_of_scope_count,
        undecided_count,
        not_listed_for_token_count,
        renamed_count,
    };
    let evaluated = evaluate_coverage_judged(&payload).unwrap_or(Outcome::InsufficientEvidence);

    let mut summary = Vec::new();
    if let Some(failure) = listing_failure {
        summary.push(Observation {
            key: "repositories-listing-error".to_owned(),
            label: "Workspace repository listing".to_owned(),
            detail: describe_failure(failure),
            source: SOURCE_REPOSITORIES.to_owned(),
            observed_at: finished_at,
        });
    }
    summary.push(Observation {
        key: "repository-coverage-summary".to_owned(),
        label: "In-scope repository coverage".to_owned(),
        detail: format!(
            "Listed: {} repository/repositories; selected: {}; out of scope: {}; undecided: {}; not listed for this token: {}; renamed: {}.",
            payload.listed_count,
            payload.selected_count,
            payload.out_of_scope_count,
            payload.undecided_count,
            payload.not_listed_for_token_count,
            payload.renamed_count
        ),
        source: SOURCE_REPOSITORIES.to_owned(),
        observed_at: finished_at,
    });

    let items: Vec<Observation> = not_covered
        .iter()
        .map(|entry| {
            let label = match entry.change {
                NotCoveredChange::Undecided => format!("Undecided repository: {}", entry.full_name),
                NotCoveredChange::NotListedForToken => {
                    format!("Not listed for this token: {}", entry.full_name)
                }
                NotCoveredChange::Renamed => format!("Renamed repository: {}", entry.full_name),
            };
            Observation {
                key: format!(
                    "not-covered-{}-{}",
                    match entry.change {
                        NotCoveredChange::Undecided => "undecided",
                        NotCoveredChange::NotListedForToken => "missing",
                        NotCoveredChange::Renamed => "renamed",
                    },
                    normalize_id(&entry.repository_uuid)
                ),
                label,
                detail: entry.detail.clone(),
                source: SOURCE_REPOSITORIES.to_owned(),
                observed_at: finished_at,
            }
        })
        .collect();

    let description = match evaluated {
        Outcome::Passed => format!(
            "All {} selected Bitbucket repository/repositories in {} are listed and every listed repository is classified.",
            payload.selected_count, bb_workspace
        ),
        Outcome::Failed => format!(
            "Bitbucket workspace {} has uncovered repositories ({} not listed for this token, {} undecided).",
            bb_workspace, payload.not_listed_for_token_count, payload.undecided_count
        ),
        Outcome::InsufficientEvidence | Outcome::NotApplicable => {
            if let Some(failure) = listing_failure {
                format!(
                    "Cannot verify in-scope repository coverage for {}: {}",
                    bb_workspace,
                    describe_failure(failure)
                )
            } else {
                format!(
                    "Repository coverage for {} could not be verified.",
                    bb_workspace
                )
            }
        }
    };

    let result = build_bounded_result(
        workspace,
        Collection {
            rule: IN_SCOPE_REPOSITORIES_COVERED,
            target: Target {
                id: bb_workspace.to_owned(),
                name: bb_workspace_name.to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![bb_workspace.to_owned()],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        evaluated,
        summary,
        items,
        description,
        serde_json::to_value(&payload).unwrap_or_default(),
        None,
        None,
    );
    let failures = not_covered
        .iter()
        .filter(|entry| entry.change != NotCoveredChange::Renamed)
        .map(|entry| resource("repository", &entry.repository_uuid, &entry.full_name));
    (
        named_failures(workspace, result, listing_complete, failures),
        not_covered,
    )
}
