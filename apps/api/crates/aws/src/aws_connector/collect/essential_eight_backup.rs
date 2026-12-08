//! Essential Eight AWS backup and immutability tests:
//! - #2 `aws-backup-vault-access-controls` (`ISM-1705`, `1706`, `1707`, `1812`, `1813`, `1814`)
//! - #7 `aws-backup-plan-coverage-and-jobs` (`ISM-1511`)
//! - #8 `aws-backup-restore-testing` (`ISM-1515`)
//! - #9 `aws-backup-vault-lock-immutability` (`ISM-1708`)
//! - #10 `aws-backup-vault-security-and-resilience` (`ISM-1811`)
//! - #12 `aws-s3-object-lock-compliance` (`ISM-1708`)

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use tokio::time::Instant;

use super::{
    Evaluation, Gap, RegionVerdict, all_pages, by,
    essential_eight::{downgrade_empty_pass, downgrade_missing_setting, settle_region},
    fact,
    iam::Authorizations,
    policy::{global_exposure, statements as resource_statements},
    rds::counted,
    regional,
};
use crate::{
    aws_connector::{
        essential_eight_constants::{
            BACKUP_MODIFY_DELETE_ACTIONS, BACKUP_READ_RESTORE_ACTIONS,
            BACKUP_VAULT_POLICY_ADMIN_ACTIONS, BackupResilienceMode, exceeds_days_checked,
            normalize_token, s3_retention_days_checked,
        },
        essential_eight_settings::{
            BACKUP_ADMIN_PRINCIPALS, BACKUP_MAX_JOB_AGE_DAYS, BACKUP_REQUIRE_CMK,
            BACKUP_RESILIENCE_MODE, BackupPlanCoverageInputs, BackupRestoreTestingInputs,
            BackupVaultAccessInputs, BackupVaultLockInputs, BackupVaultResilienceInputs,
            PLAN_BACKUP_MIN_RETENTION_DAYS, RESTORE_TEST_INTERVAL_DAYS, RecordedAllowPrincipal,
            RecordedBackupVaultAccess, RecordedBucketLock, RecordedIamBackupHolder,
            RecordedPlanRuleResilience, RecordedRestoreJob, RecordedRestoreKind,
            RecordedRestoreRegion, RecordedS3Bucket, RecordedVaultAllow, RecordedVaultDeny,
            S3_BACKUP_BUCKETS, S3_OBJECT_LOCK_MIN_RETENTION_DAYS, S3ObjectLockInputs,
            VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS, iam_principal_is_approved, to_judged_value,
            unreadable_judged, vault_principal_is_approved,
        },
        rules,
        source::{
            BackupJob, BackupPlan, BackupSelection, BackupVaultDetails, CallError, Principal,
            ProtectedResource, RestoreJob, S3ObjectLockRead, Source,
        },
    },
    connector_contract::{Coverage, CoverageReason, Outcome},
    test_settings::{self, Settings, State, Value as SettingValue},
};

const BACKUP_VAULTS_CALL: &str = "Backup ListBackupVaults";
const BACKUP_VAULT_DESCRIBE_CALL: &str = "Backup DescribeBackupVault";
const BACKUP_VAULT_POLICY_CALL: &str = "Backup GetBackupVaultAccessPolicy";
const BACKUP_PLANS_CALL: &str = "Backup ListBackupPlans";
const BACKUP_PLAN_CALL: &str = "Backup GetBackupPlan";
const BACKUP_SELECTIONS_CALL: &str = "Backup ListBackupSelections";
const BACKUP_SELECTION_CALL: &str = "Backup GetBackupSelection";
const BACKUP_PROTECTED_CALL: &str = "Backup ListProtectedResources";
const BACKUP_JOBS_CALL: &str = "Backup ListBackupJobs";
const BACKUP_RESTORE_JOBS_CALL: &str = "Backup ListRestoreJobs";
const RECOVERY_POINTS_CALL: &str = "Backup ListRecoveryPointsByBackupVault";
const IAM_AUTH_CALL: &str = "IAM GetAccountAuthorizationDetails";
const S3_LIST_BUCKETS_CALL: &str = "S3 ListBuckets";
const S3_OBJECT_LOCK_CALL: &str = "S3 GetBucketObjectLockConfiguration";

pub(crate) type RegionalVaultDetails = Vec<(
    String,
    Result<Vec<(String, Result<BackupVaultDetails, CallError>)>, CallError>,
)>;
pub(crate) type RegionalBackupPlans = Vec<(
    String,
    Result<Vec<(String, Result<BackupPlan, CallError>)>, CallError>,
)>;
pub(crate) type RegionalProtected = Vec<(String, Result<Vec<ProtectedResource>, CallError>)>;
pub(crate) type RegionalVaultPolicies =
    Vec<(String, Vec<(String, Result<Option<String>, CallError>)>)>;
type PlanSelectionEntry = (String, Result<BackupSelection, CallError>);
type PlanSelectionsByPlan = Vec<(String, Result<Vec<PlanSelectionEntry>, CallError>)>;
pub(crate) struct PlanRegionRead {
    selections_by_plan: PlanSelectionsByPlan,
    jobs: Result<Vec<BackupJob>, CallError>,
}
pub(crate) type RegionalPlanReads = Vec<(String, PlanRegionRead)>;
pub(crate) type RegionalRestoreJobs = Vec<(String, Result<Vec<RestoreJob>, CallError>)>;

/// Reads backup vaults and their `DescribeBackupVault` metadata once per selected Region.
pub(crate) async fn read_vault_details<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalVaultDetails {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let vaults = by(
            deadline,
            all_pages(|token| source.backup_vaults(region, token)),
        )
        .await;
        match vaults {
            Err(error) => out.push((region.clone(), Err(error))),
            Ok(names) => {
                let mut details = Vec::with_capacity(names.len());
                for name in names {
                    let desc = by(deadline, source.backup_vault_details(region, &name)).await;
                    details.push((name, desc));
                }
                out.push((region.clone(), Ok(details)));
            }
        }
    }
    out
}

/// Reads backup plans and their `GetBackupPlan` rules once per selected Region.
pub(crate) async fn read_backup_plans<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalBackupPlans {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let ids = by(
            deadline,
            all_pages(|token| source.backup_plan_ids(region, token)),
        )
        .await;
        match ids {
            Err(error) => out.push((region.clone(), Err(error))),
            Ok(plan_ids) => {
                let mut plans = Vec::with_capacity(plan_ids.len());
                for id in plan_ids {
                    let plan = by(deadline, source.backup_plan(region, &id)).await;
                    plans.push((id, plan));
                }
                out.push((region.clone(), Ok(plans)));
            }
        }
    }
    out
}

/// Reads protected resources once per selected Region for reuse across ISM-1511 and ISM-1515.
pub(crate) async fn read_protected_resources<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalProtected {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let listed = by(
            deadline,
            all_pages(|token| source.protected_resources(region, token)),
        )
        .await;
        out.push((region.clone(), listed));
    }
    out
}

/// Reads each backup vault's access policy once per selected Region so
/// [`backup_vault_access_controls`] can evaluate deterministically at `finished_at`.
pub(crate) async fn read_vault_access_policies<S: Source>(
    source: &S,
    vault_details: &RegionalVaultDetails,
    deadline: Instant,
) -> RegionalVaultPolicies {
    let mut out = Vec::with_capacity(vault_details.len());
    for (region, vaults_res) in vault_details {
        let mut policies = Vec::new();
        if let Ok(list) = vaults_res {
            policies.reserve(list.len());
            for (vault_name, _) in list {
                let doc = by(
                    deadline,
                    source.backup_vault_access_policy(region, vault_name),
                )
                .await;
                policies.push((vault_name.clone(), doc));
            }
        }
        out.push((region.clone(), policies));
    }
    out
}

/// Reads backup plan selections and backup job history once per selected Region so
/// [`backup_plan_coverage_and_jobs`] can evaluate deterministically at `finished_at`.
pub(crate) async fn read_plan_selections_and_jobs<S: Source>(
    source: &S,
    plans_by_region: &RegionalBackupPlans,
    deadline: Instant,
) -> RegionalPlanReads {
    let mut out = Vec::with_capacity(plans_by_region.len());
    for (region, plans_res) in plans_by_region {
        let mut selections_by_plan = Vec::new();
        if let Ok(plans) = plans_res {
            selections_by_plan.reserve(plans.len());
            for (plan_id, _) in plans {
                let sel_ids = by(
                    deadline,
                    all_pages(|token| source.backup_selection_ids(region, plan_id, token)),
                )
                .await;
                match sel_ids {
                    Err(error) => selections_by_plan.push((plan_id.clone(), Err(error))),
                    Ok(ids) => {
                        let mut sels = Vec::with_capacity(ids.len());
                        for sel_id in ids {
                            let sel =
                                by(deadline, source.backup_selection(region, plan_id, &sel_id))
                                    .await;
                            sels.push((sel_id, sel));
                        }
                        selections_by_plan.push((plan_id.clone(), Ok(sels)));
                    }
                }
            }
        }
        let jobs = by(
            deadline,
            all_pages(|token| source.backup_jobs(region, token)),
        )
        .await;
        out.push((
            region.clone(),
            PlanRegionRead {
                selections_by_plan,
                jobs,
            },
        ));
    }
    out
}

/// Reads restore job history once per selected Region so [`backup_restore_testing`] can evaluate
/// deterministically at `finished_at`.
pub(crate) async fn read_restore_jobs<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalRestoreJobs {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let jobs = by(
            deadline,
            all_pages(|token| source.restore_jobs(region, token)),
        )
        .await;
        out.push((region.clone(), jobs));
    }
    out
}

/// Simple wildcard matcher (`*` and `?`) with exact character comparison.
fn wildcard_match_exact(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for pc in p {
        let mut next = vec![false; t.len() + 1];
        if pc == '*' {
            let mut any = false;
            for j in 0..=t.len() {
                any |= dp[j];
                next[j] = any;
            }
        } else {
            for j in 0..t.len() {
                if dp[j] && (pc == '?' || pc == t[j]) {
                    next[j + 1] = true;
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
}

/// Simple wildcard matcher for AWS IAM actions (`*` and `?`), compared case-insensitively.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    wildcard_match_exact(&pattern.to_ascii_lowercase(), &text.to_ascii_lowercase())
}

/// Returns `true` when `pattern` matches `prefix + suffix` for every arbitrary `suffix`.
fn wildcard_matches_all_with_prefix(pattern: &str, prefix: &str) -> bool {
    if !pattern.ends_with('*') {
        return false;
    }
    let trimmed = pattern.trim_end_matches('*');
    prefix
        .char_indices()
        .map(|(i, _)| &prefix[..i])
        .chain(std::iter::once(prefix))
        .any(|head| wildcard_match_exact(trimmed, head))
}

fn aws_partition(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else if region.starts_with("us-iso-") {
        "aws-iso"
    } else if region.starts_with("us-isob-") {
        "aws-iso-b"
    } else if region.starts_with("eu-isoe-") {
        "aws-iso-e"
    } else if region.starts_with("us-isof-") {
        "aws-iso-f"
    } else if region.starts_with("eusc-") {
        "aws-eusc"
    } else {
        "aws"
    }
}

fn json_string_list(value: Option<&Value>) -> Option<Vec<String>> {
    match value {
        None => Some(Vec::new()),
        Some(Value::String(s)) => Some(vec![s.clone()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(_) => None,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BackupGrants {
    read_restore: bool,
    modify_delete: bool,
    vault_policy_admin: bool,
}

#[derive(Clone, Copy)]
struct VaultScope<'a> {
    region: &'a str,
    account_id: &'a str,
    vault_name: &'a str,
}

/// Evaluates an IAM policy JSON document for Allow statements matching backup read/restore,
/// modify/delete, or vault access-policy administration actions. Returns `None` if the document
/// is not valid IAM policy JSON.
fn iam_policy_backup_grants(document: &str) -> Option<BackupGrants> {
    let doc: Value = serde_json::from_str(document).ok()?;
    let statements = match doc.get("Statement")? {
        Value::Array(arr) => arr.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let mut grants = BackupGrants::default();
    for stmt in statements {
        let obj = stmt.as_object()?;
        let effect = obj.get("Effect").and_then(Value::as_str)?;
        if effect != "Allow" && effect != "Deny" {
            return None;
        }
        let actions = json_string_list(obj.get("Action"))?;
        let not_actions = json_string_list(obj.get("NotAction"))?;
        if effect != "Allow" {
            continue;
        }
        let matches_set = |targets: &[&str]| -> bool {
            if !actions.is_empty() {
                targets
                    .iter()
                    .any(|target| actions.iter().any(|pat| wildcard_match(pat, target)))
            } else if !not_actions.is_empty() {
                targets
                    .iter()
                    .any(|target| !not_actions.iter().any(|pat| wildcard_match(pat, target)))
            } else {
                false
            }
        };
        if matches_set(BACKUP_READ_RESTORE_ACTIONS) {
            grants.read_restore = true;
        }
        if matches_set(BACKUP_MODIFY_DELETE_ACTIONS) {
            grants.modify_delete = true;
        }
        if matches_set(BACKUP_VAULT_POLICY_ADMIN_ACTIONS) {
            grants.vault_policy_admin = true;
        }
    }
    Some(grants)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct VaultAllowExposure {
    unauthorized: Vec<String>,
    unjudged: Vec<String>,
}

enum AllowConditionNarrowing {
    ApprovedOnly,
    Unjudged(String),
    None,
}

fn statement_grants_backup_actions(obj: &Map<String, Value>) -> Option<bool> {
    let actions = json_string_list(obj.get("Action"))?;
    let not_actions = json_string_list(obj.get("NotAction"))?;
    let has_action = obj.contains_key("Action");
    let has_not_action = obj.contains_key("NotAction");
    if has_action == has_not_action {
        return None;
    }
    let matches_set = |targets: &[&str]| -> bool {
        if has_action {
            targets
                .iter()
                .any(|target| actions.iter().any(|pat| wildcard_match(pat, target)))
        } else {
            targets
                .iter()
                .any(|target| !not_actions.iter().any(|pat| wildcard_match(pat, target)))
        }
    };
    Some(matches_set(BACKUP_READ_RESTORE_ACTIONS) || matches_set(BACKUP_MODIFY_DELETE_ACTIONS))
}

fn allow_condition_principal_narrowing(
    condition: Option<&Value>,
    account_id: &str,
    approved_admins: &BTreeSet<String>,
) -> Option<AllowConditionNarrowing> {
    let Some(value) = condition else {
        return Some(AllowConditionNarrowing::None);
    };
    let cond_map = value.as_object()?;
    let mut unjudged_reason: Option<String> = None;
    for (op, keys) in cond_map {
        let key_map = keys.as_object()?;
        for (key, raw_vals) in key_map {
            if !key.eq_ignore_ascii_case("aws:principalarn") {
                continue;
            }
            let vals = json_string_list(Some(raw_vals))?;
            if vals.is_empty() {
                unjudged_reason.get_or_insert_with(|| format!("{op} on {key}"));
                continue;
            }
            let exact_op = matches!(
                op.as_str(),
                "ArnEquals" | "StringEquals" | "StringEqualsIgnoreCase"
            );
            let like_op = matches!(op.as_str(), "ArnLike" | "StringLike");
            let negated_or_if_exists = op.contains("Not") || op.ends_with("IfExists");
            if exact_op || like_op {
                let has_dynamic = vals
                    .iter()
                    .any(|v| v.contains(['*', '?']) || v.contains("${"));
                if has_dynamic {
                    unjudged_reason.get_or_insert_with(|| format!("{op} on {key}"));
                } else if vals
                    .iter()
                    .all(|v| vault_principal_is_approved(v, account_id, approved_admins))
                {
                    return Some(AllowConditionNarrowing::ApprovedOnly);
                }
            } else if !negated_or_if_exists {
                unjudged_reason.get_or_insert_with(|| format!("{op} on {key}"));
            }
        }
    }
    Some(match unjudged_reason {
        Some(reason) => AllowConditionNarrowing::Unjudged(reason),
        None => AllowConditionNarrowing::None,
    })
}

/// Inspects every `Allow` statement in a backup vault resource policy for principals outside
/// `approved_admins` (including cross-account ARNs, account roots, specific same-account IAM
/// principals, and wildcard statements not narrowed to approved `aws:PrincipalArn` values).
fn vault_policy_unauthorized_allows(
    document: &str,
    account_id: &str,
    approved_admins: &BTreeSet<String>,
) -> Option<VaultAllowExposure> {
    let doc: Value = serde_json::from_str(document).ok()?;
    let statements = match doc.get("Statement")? {
        Value::Array(arr) if !arr.is_empty() => arr.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let mut out = VaultAllowExposure::default();
    for (idx, stmt) in statements.into_iter().enumerate() {
        let obj = stmt.as_object()?;
        let effect = obj.get("Effect").and_then(Value::as_str)?;
        if effect != "Allow" && effect != "Deny" {
            return None;
        }
        if effect != "Allow" {
            continue;
        }
        if !statement_grants_backup_actions(obj)? {
            continue;
        }
        let label = match obj.get("Sid").and_then(Value::as_str) {
            Some(sid) if !sid.is_empty() => format!("statement {} ({sid})", idx + 1),
            _ => format!("statement {}", idx + 1),
        };
        let narrowing =
            allow_condition_principal_narrowing(obj.get("Condition"), account_id, approved_admins)?;

        match (obj.get("Principal"), obj.get("NotPrincipal")) {
            (None, Some(_)) => match narrowing {
                AllowConditionNarrowing::ApprovedOnly => {}
                AllowConditionNarrowing::Unjudged(reason) => out.unjudged.push(format!(
                    "{label} uses NotPrincipal with unjudged condition ({reason})"
                )),
                AllowConditionNarrowing::None => out.unauthorized.push(format!(
                    "{label} allows backup access via NotPrincipal outside approved backup administrators"
                )),
            },
            (Some(principal_val), None) => {
                let mut unapproved_principals: Vec<String> = Vec::new();
                match principal_val {
                    Value::String(s) if s == "*" => {
                        unapproved_principals.push("*".to_owned());
                    }
                    Value::Object(kinds) if !kinds.is_empty() => {
                        for (kind, raw) in kinds {
                            let names = json_string_list(Some(raw))?;
                            if names.is_empty() {
                                return None;
                            }
                            for name in names {
                                let approved = if kind == "AWS" {
                                    vault_principal_is_approved(&name, account_id, approved_admins)
                                } else {
                                    let norm = normalize_token(&name);
                                    !norm.is_empty()
                                        && norm != "*"
                                        && !norm.contains(['*', '?'])
                                        && !norm.contains("${")
                                        && approved_admins.contains(&norm)
                                };
                                if !approved {
                                    unapproved_principals.push(format!("{kind}:{name}"));
                                }
                            }
                        }
                    }
                    _ => return None,
                }
                if unapproved_principals.is_empty() {
                    continue;
                }
                match narrowing {
                    AllowConditionNarrowing::ApprovedOnly => {}
                    AllowConditionNarrowing::Unjudged(reason) => out.unjudged.push(format!(
                        "{label} allows principal(s) ({}) under an unjudged aws:PrincipalArn condition ({reason})",
                        unapproved_principals.join(", ")
                    )),
                    AllowConditionNarrowing::None => out.unauthorized.push(format!(
                        "{label} grants backup access to unapproved principal(s) ({})",
                        unapproved_principals.join(", ")
                    )),
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Checks whether a vault access policy JSON explicitly denies EVERY action in `required_actions`
/// for non-approved principals (i.e. `Effect == Deny` targeting `*` / `{"AWS": "*"}`, without
/// `NotResource`, with `Resource` matching the vault ARN and, when `require_recovery_points` is
/// set, all recovery-point resources in the Region/account, and with either no `Condition` or a
/// negated `aws:PrincipalArn` condition whose values are a subset of `approved_admins`).
fn vault_policy_denies_all(
    document: &str,
    required_actions: &[&str],
    approved_admins: &BTreeSet<String>,
    scope: VaultScope<'_>,
    require_recovery_points: bool,
) -> Option<bool> {
    let doc: Value = serde_json::from_str(document).ok()?;
    let statements = match doc.get("Statement")? {
        Value::Array(arr) if !arr.is_empty() => arr.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let partition = aws_partition(scope.region);
    let vault_arn = format!(
        "arn:{partition}:backup:{}:{}:backup-vault:{}",
        scope.region, scope.account_id, scope.vault_name
    );
    let rp_prefix = format!(
        "arn:{partition}:backup:{}:{}:recovery-point:",
        scope.region, scope.account_id
    );
    let mut denied_vault: BTreeSet<String> = BTreeSet::new();
    let mut denied_rp: BTreeSet<String> = BTreeSet::new();
    for stmt in statements {
        let obj = stmt.as_object()?;
        let effect = obj.get("Effect").and_then(Value::as_str)?;
        if effect != "Allow" && effect != "Deny" {
            return None;
        }
        if effect != "Deny" {
            continue;
        }
        let principal_all = match obj.get("Principal") {
            Some(Value::String(s)) => s == "*",
            Some(Value::Object(map)) => map.get("AWS").is_some_and(|v| match v {
                Value::String(s) => s == "*",
                Value::Array(arr) => arr.iter().any(|x| x.as_str() == Some("*")),
                _ => false,
            }),
            _ => false,
        };
        if !principal_all {
            continue;
        }
        let _ = json_string_list(obj.get("NotResource"))?;
        if obj.contains_key("NotResource") {
            continue;
        }
        let resources = json_string_list(obj.get("Resource"))?;
        if resources.is_empty() {
            continue;
        }
        let covers_vault = resources
            .iter()
            .any(|pat| wildcard_match_exact(pat.trim(), &vault_arn));
        let covers_rp = resources
            .iter()
            .any(|pat| wildcard_matches_all_with_prefix(pat.trim(), &rp_prefix));
        if !covers_vault && !covers_rp {
            continue;
        }
        // Condition must either be absent (denies everyone) or only exempt approved backup admins.
        let condition_safe = match obj.get("Condition") {
            None => true,
            Some(Value::Object(cond_map)) => cond_map.iter().all(|(op, keys)| {
                let op_ok = matches!(
                    op.as_str(),
                    "ArnNotEquals" | "ArnNotLike" | "StringNotEquals" | "StringNotLike"
                );
                if !op_ok {
                    return false;
                }
                let Some(key_map) = keys.as_object() else {
                    return false;
                };
                key_map.iter().all(|(key, val)| {
                    if !key.eq_ignore_ascii_case("aws:principalarn") {
                        return false;
                    }
                    json_string_list(Some(val)).is_some_and(|vals| {
                        !vals.is_empty()
                            && vals.iter().all(|v| {
                                vault_principal_is_approved(v, scope.account_id, approved_admins)
                            })
                    })
                })
            }),
            Some(_) => false,
        };
        if !condition_safe {
            continue;
        }
        let actions = json_string_list(obj.get("Action"))?;
        for target in required_actions {
            if actions.iter().any(|pat| wildcard_match(pat, target)) {
                if covers_vault {
                    denied_vault.insert((*target).to_owned());
                }
                if covers_rp {
                    denied_rp.insert((*target).to_owned());
                }
            }
        }
    }
    Some(required_actions.iter().all(|action| {
        denied_vault.contains(*action) && (!require_recovery_points || denied_rp.contains(*action))
    }))
}

fn action_mask(actions: &[String], targets: &[&str]) -> u8 {
    let mut mask = 0u8;
    for (idx, target) in targets.iter().enumerate() {
        if actions.iter().any(|pat| wildcard_match(pat, target)) {
            mask |= 1u8 << idx;
        }
    }
    mask
}

/// Extracts compact Allow-statement inputs from a vault access policy JSON for offline replay,
/// mirroring [`vault_policy_unauthorized_allows`].
fn extract_recorded_vault_allows(document: &str) -> Option<Vec<RecordedVaultAllow>> {
    let doc: Value = serde_json::from_str(document).ok()?;
    let statements = match doc.get("Statement")? {
        Value::Array(arr) if !arr.is_empty() => arr.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let mut out = Vec::new();
    for stmt in statements {
        let obj = stmt.as_object()?;
        let effect = obj.get("Effect").and_then(Value::as_str)?;
        if effect != "Allow" && effect != "Deny" {
            return None;
        }
        if effect != "Allow" {
            continue;
        }
        if !statement_grants_backup_actions(obj)? {
            continue;
        }
        let mut narrowing_arn_sets = Vec::new();
        let mut has_unjudged_condition = false;
        if let Some(cond_val) = obj.get("Condition") {
            let cond_map = cond_val.as_object()?;
            for (op, keys) in cond_map {
                let key_map = keys.as_object()?;
                for (key, raw_vals) in key_map {
                    if !key.eq_ignore_ascii_case("aws:principalarn") {
                        continue;
                    }
                    let vals = json_string_list(Some(raw_vals))?;
                    if vals.is_empty() {
                        has_unjudged_condition = true;
                        continue;
                    }
                    let exact_op = matches!(
                        op.as_str(),
                        "ArnEquals" | "StringEquals" | "StringEqualsIgnoreCase"
                    );
                    let like_op = matches!(op.as_str(), "ArnLike" | "StringLike");
                    let negated_or_if_exists = op.contains("Not") || op.ends_with("IfExists");
                    if exact_op || like_op {
                        let has_dynamic = vals
                            .iter()
                            .any(|v| v.contains(['*', '?']) || v.contains("${"));
                        if has_dynamic {
                            has_unjudged_condition = true;
                        } else {
                            narrowing_arn_sets.push(vals);
                        }
                    } else if !negated_or_if_exists {
                        has_unjudged_condition = true;
                    }
                }
            }
        }
        let principals = match (obj.get("Principal"), obj.get("NotPrincipal")) {
            (None, Some(_)) => vec![RecordedAllowPrincipal::Any],
            (Some(principal_val), None) => match principal_val {
                Value::String(s) if s == "*" => vec![RecordedAllowPrincipal::Any],
                Value::Object(kinds) if !kinds.is_empty() => {
                    let mut list = Vec::new();
                    for (kind, raw) in kinds {
                        let names = json_string_list(Some(raw))?;
                        if names.is_empty() {
                            return None;
                        }
                        for name in names {
                            if kind == "AWS" {
                                list.push(RecordedAllowPrincipal::Aws { value: name });
                            } else {
                                list.push(RecordedAllowPrincipal::Other { value: name });
                            }
                        }
                    }
                    list
                }
                _ => return None,
            },
            _ => return None,
        };
        out.push(RecordedVaultAllow {
            principals,
            narrowing_arn_sets,
            has_unjudged_condition,
        });
    }
    Some(out)
}

/// Extracts compact Deny-statement bitmasks from a vault access policy JSON for offline replay,
/// mirroring [`vault_policy_denies_all`].
fn extract_recorded_vault_denies(
    document: &str,
    scope: VaultScope<'_>,
) -> Option<Vec<RecordedVaultDeny>> {
    let doc: Value = serde_json::from_str(document).ok()?;
    let statements = match doc.get("Statement")? {
        Value::Array(arr) if !arr.is_empty() => arr.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let partition = aws_partition(scope.region);
    let vault_arn = format!(
        "arn:{partition}:backup:{}:{}:backup-vault:{}",
        scope.region, scope.account_id, scope.vault_name
    );
    let rp_prefix = format!(
        "arn:{partition}:backup:{}:{}:recovery-point:",
        scope.region, scope.account_id
    );
    let mut out = Vec::new();
    for stmt in statements {
        let obj = stmt.as_object()?;
        let effect = obj.get("Effect").and_then(Value::as_str)?;
        if effect != "Allow" && effect != "Deny" {
            return None;
        }
        if effect != "Deny" {
            continue;
        }
        let principal_all = match obj.get("Principal") {
            Some(Value::String(s)) => s == "*",
            Some(Value::Object(map)) => map.get("AWS").is_some_and(|v| match v {
                Value::String(s) => s == "*",
                Value::Array(arr) => arr.iter().any(|x| x.as_str() == Some("*")),
                _ => false,
            }),
            _ => false,
        };
        if !principal_all {
            continue;
        }
        let _ = json_string_list(obj.get("NotResource"))?;
        if obj.contains_key("NotResource") {
            continue;
        }
        let resources = json_string_list(obj.get("Resource"))?;
        if resources.is_empty() {
            continue;
        }
        let covers_vault = resources
            .iter()
            .any(|pat| wildcard_match_exact(pat.trim(), &vault_arn));
        let covers_rp = resources
            .iter()
            .any(|pat| wildcard_matches_all_with_prefix(pat.trim(), &rp_prefix));
        if !covers_vault && !covers_rp {
            continue;
        }
        let mut exempt_arns = Vec::new();
        let condition_safe = match obj.get("Condition") {
            None => true,
            Some(Value::Object(cond_map)) => {
                let mut ok = true;
                for (op, keys) in cond_map {
                    let op_ok = matches!(
                        op.as_str(),
                        "ArnNotEquals" | "ArnNotLike" | "StringNotEquals" | "StringNotLike"
                    );
                    let Some(key_map) = op_ok.then(|| keys.as_object()).flatten() else {
                        ok = false;
                        break;
                    };
                    for (key, val) in key_map {
                        if !key.eq_ignore_ascii_case("aws:principalarn") {
                            ok = false;
                            break;
                        }
                        match json_string_list(Some(val)) {
                            Some(vals) if !vals.is_empty() => exempt_arns.extend(vals),
                            _ => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if !ok {
                        break;
                    }
                }
                ok
            }
            Some(_) => false,
        };
        if !condition_safe {
            continue;
        }
        let actions = json_string_list(obj.get("Action"))?;
        let read_mask = action_mask(&actions, BACKUP_READ_RESTORE_ACTIONS);
        let modify_mask = action_mask(&actions, BACKUP_MODIFY_DELETE_ACTIONS);
        let policy_admin_mask = action_mask(&actions, BACKUP_VAULT_POLICY_ADMIN_ACTIONS);
        if read_mask == 0 && modify_mask == 0 && policy_admin_mask == 0 {
            continue;
        }
        out.push(RecordedVaultDeny {
            read_vault_mask: if covers_vault { read_mask } else { 0 },
            read_rp_mask: if covers_rp { read_mask } else { 0 },
            modify_vault_mask: if covers_vault { modify_mask } else { 0 },
            modify_rp_mask: if covers_rp { modify_mask } else { 0 },
            policy_admin_vault_mask: if covers_vault { policy_admin_mask } else { 0 },
            exempt_arns,
        });
    }
    Some(out)
}

/// Whether an AWS Backup vault is irreversibly immutable at `now` (either an AVAILABLE
/// `LOGICALLY_AIR_GAPPED_BACKUP_VAULT` or Compliance-mode Vault Lock with `LockDate <= now`).
/// Returns `Ok(true)` if irreversibly immutable, `Ok(false)` if unlocked / Governance-only /
/// still in grace period / failed state, or `Err(reason)` if vault state/lock fields are missing
/// or still being created.
fn vault_immutability_state(
    vault: &BackupVaultDetails,
    now: DateTime<Utc>,
) -> Result<bool, String> {
    let vault_type = vault.vault_type.as_deref().map(normalize_token);
    if vault_type.as_deref() == Some("logically_air_gapped_backup_vault") {
        return match vault.vault_state.as_deref().map(normalize_token).as_deref() {
            Some("available") => Ok(true),
            Some("failed") => Ok(false),
            Some("creating") => Err(format!(
                "Logically air-gapped vault {} is still CREATING.",
                vault.name
            )),
            _ => Err(format!(
                "Logically air-gapped vault {} reported an undocumented or missing VaultState.",
                vault.name
            )),
        };
    }
    match vault.locked {
        Some(false) => Ok(false),
        Some(true) => match vault.lock_date {
            None => Ok(false), // Governance-mode lock (removable by backup admins)
            Some(lock_date) => Ok(lock_date <= now),
        },
        None => Err(format!(
            "DescribeBackupVault did not report Locked state for vault {}.",
            vault.name
        )),
    }
}

fn principal_backup_grants(
    authorizations: &Authorizations,
    principal: &Principal,
    through: &str,
    grants: &mut BackupGrants,
    unread: &mut Vec<String>,
) {
    for arn in &principal.attached {
        if arn.ends_with(":iam::aws:policy/AdministratorAccess") {
            grants.read_restore = true;
            grants.modify_delete = true;
            grants.vault_policy_admin = true;
            continue;
        }
        match authorizations
            .policy_document(arn)
            .and_then(iam_policy_backup_grants)
        {
            Some(found) => {
                grants.read_restore |= found.read_restore;
                grants.modify_delete |= found.modify_delete;
                grants.vault_policy_admin |= found.vault_policy_admin;
            }
            None => unread.push(format!(
                "{}{through}",
                arn.rsplit('/').next().unwrap_or(arn)
            )),
        }
    }
    for inline in &principal.inline {
        match iam_policy_backup_grants(&inline.document) {
            Some(found) => {
                grants.read_restore |= found.read_restore;
                grants.modify_delete |= found.modify_delete;
                grants.vault_policy_admin |= found.vault_policy_admin;
            }
            None => unread.push(format!("inline policy {}{through}", inline.name)),
        }
    }
}

/// #2 `aws-backup-vault-access-controls`
/// (`ISM-1705`, `ISM-1706`, `ISM-1707`, `ISM-1812`, `ISM-1813`, `ISM-1814`).
pub(crate) fn backup_vault_access_controls(
    account_id: &str,
    vault_details: &RegionalVaultDetails,
    vault_policies: &RegionalVaultPolicies,
    authorization: &Result<Authorizations, CallError>,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Evaluation {
    let approved_set: Option<BTreeSet<String>> =
        settings.names(BACKUP_ADMIN_PRINCIPALS.key).map(|list| {
            list.into_iter()
                .map(|p| normalize_token(&p))
                .filter(|p| !p.is_empty())
                .collect()
        });

    let mut non_approved_read: Vec<String> = Vec::new();
    let mut non_approved_modify: Vec<String> = Vec::new();
    let mut non_approved_policy_admin: Vec<String> = Vec::new();
    let mut iam_unread: Vec<String> = Vec::new();
    let mut iam_holders: Vec<RecordedIamBackupHolder> = Vec::new();
    let mut iam_error: Option<CallError> = None;

    match authorization {
        Err(error) => iam_error = Some(*error),
        Ok(authz) => {
            for user in authz.users() {
                let name_norm = normalize_token(&user.name);
                let mut grants = BackupGrants::default();
                let mut principal_unread = Vec::new();
                principal_backup_grants(authz, user, "", &mut grants, &mut principal_unread);
                for group_name in &user.groups {
                    match authz.group(group_name) {
                        Some(group) => principal_backup_grants(
                            authz,
                            group,
                            &format!(" (group {group_name})"),
                            &mut grants,
                            &mut principal_unread,
                        ),
                        None => principal_unread.push(format!("group {group_name}")),
                    }
                }
                if !name_norm.is_empty()
                    && (grants.read_restore || grants.modify_delete || grants.vault_policy_admin)
                {
                    iam_holders.push(RecordedIamBackupHolder {
                        kind: "user".to_owned(),
                        name: name_norm.clone(),
                        read_restore: grants.read_restore,
                        modify_delete: grants.modify_delete,
                        vault_policy_admin: grants.vault_policy_admin,
                    });
                }
                if let Some(approved) = &approved_set
                    && !iam_principal_is_approved("user", &name_norm, account_id, approved)
                {
                    iam_unread.extend(principal_unread);
                    if grants.read_restore {
                        non_approved_read.push(format!("user {}", user.name));
                    }
                    if grants.modify_delete {
                        non_approved_modify.push(format!("user {}", user.name));
                    }
                    if grants.vault_policy_admin {
                        non_approved_policy_admin.push(format!("user {}", user.name));
                    }
                }
            }
            for role in authz.roles() {
                let name_norm = normalize_token(&role.name);
                let mut grants = BackupGrants::default();
                let mut principal_unread = Vec::new();
                principal_backup_grants(authz, role, "", &mut grants, &mut principal_unread);
                if !name_norm.is_empty()
                    && (grants.read_restore || grants.modify_delete || grants.vault_policy_admin)
                {
                    iam_holders.push(RecordedIamBackupHolder {
                        kind: "role".to_owned(),
                        name: name_norm.clone(),
                        read_restore: grants.read_restore,
                        modify_delete: grants.modify_delete,
                        vault_policy_admin: grants.vault_policy_admin,
                    });
                }
                if let Some(approved) = &approved_set
                    && !iam_principal_is_approved("role", &name_norm, account_id, approved)
                {
                    iam_unread.extend(principal_unread);
                    if grants.read_restore {
                        non_approved_read.push(format!("role {}", role.name));
                    }
                    if grants.modify_delete {
                        non_approved_modify.push(format!("role {}", role.name));
                    }
                    if grants.vault_policy_admin {
                        non_approved_policy_admin.push(format!("role {}", role.name));
                    }
                }
            }
        }
    }

    let region_count = vault_details.len().min(vault_policies.len());
    let mut total_vaults: usize = 0;
    let mut any_list_error = false;
    let mut recorded_vaults: Vec<RecordedBackupVaultAccess> = Vec::new();
    let mut verdicts = Vec::with_capacity(region_count);

    for ((region, vaults_res), (_, policies_list)) in
        vault_details.iter().zip(vault_policies.iter())
    {
        let list = match vaults_res {
            Err(error) => {
                any_list_error = true;
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Unread(*error, BACKUP_VAULTS_CALL.to_owned()),
                ));
                continue;
            }
            Ok(list) => list,
        };
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();

        if approved_set.is_some()
            && let Some(err) = iam_error
        {
            gaps.push(Gap::call(IAM_AUTH_CALL, err));
        }
        for ((vault_name, desc_res), (_, policy_res)) in list.iter().zip(policies_list.iter()) {
            if let Some(next) = total_vaults.checked_add(1) {
                total_vaults = next;
            }
            let mut vault_unjudged = false;
            let vault_desc = match desc_res {
                Ok(desc) => Some(desc),
                Err(error) => {
                    vault_unjudged = true;
                    gaps.push(Gap::call_for(
                        BACKUP_VAULT_DESCRIBE_CALL,
                        vault_name,
                        *error,
                    ));
                    None
                }
            };
            let vault_locked = vault_desc.map(|d| vault_immutability_state(d, finished_at));
            let (air_gapped_available, locked_compliance, lock_date) = match vault_desc {
                Some(desc) => {
                    let is_air_gapped = desc
                        .vault_type
                        .as_deref()
                        .is_some_and(|t| normalize_token(t) == "logically_air_gapped_backup_vault");
                    if is_air_gapped {
                        let available = desc
                            .vault_state
                            .as_deref()
                            .is_some_and(|s| normalize_token(s) == "available");
                        (available, false, None)
                    } else if desc.locked == Some(true) && desc.lock_date.is_some() {
                        (false, true, desc.lock_date)
                    } else {
                        (false, false, None)
                    }
                }
                None => (false, false, None),
            };
            if matches!(vault_locked, Some(Err(_))) {
                vault_unjudged = true;
            }

            let policy_doc = match policy_res {
                Ok(doc) => doc,
                Err(error) => {
                    gaps.push(Gap::call_for(BACKUP_VAULT_POLICY_CALL, vault_name, *error));
                    recorded_vaults.push(RecordedBackupVaultAccess {
                        policy_read: false,
                        public_exposure: false,
                        unjudged: true,
                        air_gapped_available,
                        locked_compliance,
                        lock_date,
                        allow_statements: Vec::new(),
                        deny_statements: Vec::new(),
                    });
                    continue;
                }
            };

            let mut public_exposure = false;
            if let Some(doc) = policy_doc {
                match resource_statements(doc) {
                    None => {
                        gaps.push(Gap::unreadable_for(
                            BACKUP_VAULT_POLICY_CALL,
                            format!(
                                "{BACKUP_VAULT_POLICY_CALL} returned an unparseable policy for vault {vault_name}."
                            ),
                        ));
                        recorded_vaults.push(RecordedBackupVaultAccess {
                            policy_read: false,
                            public_exposure: false,
                            unjudged: true,
                            air_gapped_available,
                            locked_compliance,
                            lock_date,
                            allow_statements: Vec::new(),
                            deny_statements: Vec::new(),
                        });
                        continue;
                    }
                    Some(parsed) => {
                        let exp = global_exposure(&parsed);
                        if !exp.public.is_empty() {
                            public_exposure = true;
                            failures.push(format!(
                                "Backup vault {vault_name} has a public access policy ({}).",
                                exp.public.join("; ")
                            ));
                        }
                        if !exp.unjudged.is_empty() {
                            vault_unjudged = true;
                            unproven.push(format!(
                                "Backup vault {vault_name} has an unjudged access policy condition ({}).",
                                exp.unjudged.join("; ")
                            ));
                        }
                    }
                }
            }

            let scope = VaultScope {
                region,
                account_id,
                vault_name,
            };
            let extracted_policy = match policy_doc {
                None => Some((Vec::new(), Vec::new())),
                Some(doc) => match (
                    extract_recorded_vault_allows(doc),
                    extract_recorded_vault_denies(doc, scope),
                ) {
                    (Some(allows), Some(denies)) => Some((allows, denies)),
                    _ => None,
                },
            };

            let Some(approved) = &approved_set else {
                let (policy_read, allow_statements, deny_statements) = match extracted_policy {
                    Some((allows, denies)) => (true, allows, denies),
                    None => (false, Vec::new(), Vec::new()),
                };
                recorded_vaults.push(RecordedBackupVaultAccess {
                    policy_read,
                    public_exposure,
                    unjudged: vault_unjudged,
                    air_gapped_available,
                    locked_compliance,
                    lock_date,
                    allow_statements,
                    deny_statements,
                });
                continue;
            };

            let (allow_statements, deny_statements) = match extracted_policy {
                Some(pair) => pair,
                None => {
                    gaps.push(Gap::unreadable_for(
                        BACKUP_VAULT_POLICY_CALL,
                        format!(
                            "{BACKUP_VAULT_POLICY_CALL} returned an unparseable policy for vault {vault_name}."
                        ),
                    ));
                    recorded_vaults.push(RecordedBackupVaultAccess {
                        policy_read: false,
                        public_exposure,
                        unjudged: true,
                        air_gapped_available,
                        locked_compliance,
                        lock_date,
                        allow_statements: Vec::new(),
                        deny_statements: Vec::new(),
                    });
                    continue;
                }
            };

            recorded_vaults.push(RecordedBackupVaultAccess {
                policy_read: true,
                public_exposure,
                unjudged: vault_unjudged,
                air_gapped_available,
                locked_compliance,
                lock_date,
                allow_statements,
                deny_statements,
            });

            if let Some(doc) = policy_doc
                && let Some(allow_exp) = vault_policy_unauthorized_allows(doc, account_id, approved)
            {
                if !allow_exp.unauthorized.is_empty() {
                    failures.push(format!(
                        "Backup vault {vault_name} access policy allows unauthorized principals ({}).",
                        allow_exp.unauthorized.join("; ")
                    ));
                }
                if !allow_exp.unjudged.is_empty() {
                    unproven.push(format!(
                        "Backup vault {vault_name} access policy has an unjudged Allow condition ({}).",
                        allow_exp.unjudged.join("; ")
                    ));
                }
            }
            if iam_error.is_some() {
                continue;
            }
            let denies_read = match policy_doc {
                None => Some(false),
                Some(doc) => {
                    vault_policy_denies_all(doc, BACKUP_READ_RESTORE_ACTIONS, approved, scope, true)
                }
            };
            let denies_modify = match policy_doc {
                None => Some(false),
                Some(doc) => vault_policy_denies_all(
                    doc,
                    BACKUP_MODIFY_DELETE_ACTIONS,
                    approved,
                    scope,
                    true,
                ),
            };
            let denies_policy_admin = match policy_doc {
                None => Some(false),
                Some(doc) => vault_policy_denies_all(
                    doc,
                    BACKUP_VAULT_POLICY_ADMIN_ACTIONS,
                    approved,
                    scope,
                    false,
                ),
            };

            if !non_approved_read.is_empty() {
                match denies_read {
                    Some(true) => {}
                    Some(false) => failures.push(format!(
                        "Non-backup IAM principals ({}) retain effective read/restore access to vault {vault_name}.",
                        non_approved_read.join(", ")
                    )),
                    None => unproven.push(format!(
                        "Access policy of vault {vault_name} could not be parsed for read/restore Deny checks."
                    )),
                }
            }
            if !non_approved_modify.is_empty() {
                let immutable = matches!(vault_locked, Some(Ok(true)));
                if !immutable {
                    match denies_modify {
                        Some(true) => {}
                        Some(false) => failures.push(format!(
                            "Non-backup IAM principals ({}) retain effective modify/delete access to vault {vault_name}.",
                            non_approved_modify.join(", ")
                        )),
                        None => unproven.push(format!(
                            "Access policy of vault {vault_name} could not be parsed for modify/delete Deny checks."
                        )),
                    }
                } else if !non_approved_policy_admin.is_empty() {
                    match denies_policy_admin {
                        Some(true) => {}
                        Some(false) => failures.push(format!(
                            "Non-backup IAM principals ({}) retain effective vault access-policy administration permissions on Compliance-locked vault {vault_name}.",
                            non_approved_policy_admin.join(", ")
                        )),
                        None => unproven.push(format!(
                            "Access policy of vault {vault_name} could not be parsed for vault-policy administration Deny checks."
                        )),
                    }
                }
            }
            if let Some(Err(msg)) = vault_locked {
                unproven.push(msg);
            }
        }
        if !iam_unread.is_empty() {
            unproven.push(format!(
                "IAM policies could not be read for backup access analysis: {}.",
                iam_unread.join(", ")
            ));
        }
        let passes = if list.is_empty() {
            "No backup vault in this Region.".to_owned()
        } else {
            format!(
                "{} checked; access is restricted to approved backup administrators.",
                counted(list.len(), "backup vault")
            )
        };
        verdicts.push((
            region.clone(),
            settle_region(failures, unproven, gaps, true, passes),
        ));
    }

    let mut eval = regional(
        "AWS Backup vault access controls",
        "AWS Backup ListBackupVaults, DescribeBackupVault, GetBackupVaultAccessPolicy and IAM GetAccountAuthorizationDetails",
        verdicts,
    );
    if approved_set.is_none() {
        eval = downgrade_missing_setting(
            eval,
            "backup-admin-principals",
            "Approved backup administrator principals",
            &test_settings::missing_setting_detail(&BACKUP_ADMIN_PRINCIPALS),
        );
    } else if total_vaults == 0 && !any_list_error {
        eval = downgrade_empty_pass(
            eval,
            "no-backup-vaults",
            "AWS Backup vaults",
            "No AWS Backup vaults exist in any selected Region.",
            BACKUP_VAULTS_CALL,
        );
    }
    let inputs = BackupVaultAccessInputs {
        account_id: account_id.to_owned(),
        region_count,
        any_region_list_error: any_list_error,
        iam_read: iam_error.is_none(),
        any_iam_policy_unread: !iam_unread.is_empty(),
        iam_holders,
        vaults: recorded_vaults,
    };
    eval.with_judging(settings.clone(), to_judged_value(inputs))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectionCoverage {
    Excluded,
    Covered,
    Conditional,
    NotMatched,
}

/// Matches an AWS Backup selection ARN pattern supporting `*` wildcards (including `"*"`,
/// trailing-`*` prefix patterns such as `arn:aws:s3:::prod-*`, and resource-type wildcards
/// such as `arn:aws:ec2:*:*:volume/*`), case-insensitively.
fn selection_arn_matches(pattern: &str, arn: &str) -> bool {
    let pat = normalize_token(pattern);
    if pat.is_empty() {
        return false;
    }
    let text = normalize_token(arn);
    if pat == "*" {
        return true;
    }
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for pc in p {
        let mut next = vec![false; t.len() + 1];
        if pc == '*' {
            let mut any = false;
            for j in 0..=t.len() {
                any |= dp[j];
                next[j] = any;
            }
        } else {
            for j in 0..t.len() {
                if dp[j] && pc == t[j] {
                    next[j + 1] = true;
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
}

fn evaluate_selection_for_arn(sel: &BackupSelection, arn: &str) -> SelectionCoverage {
    if sel
        .not_resources
        .iter()
        .any(|excl| selection_arn_matches(excl, arn))
    {
        return SelectionCoverage::Excluded;
    }
    if sel.uses_tags_or_conditions {
        return SelectionCoverage::Conditional;
    }
    if sel
        .resources
        .iter()
        .any(|pat| selection_arn_matches(pat, arn))
    {
        SelectionCoverage::Covered
    } else {
        SelectionCoverage::NotMatched
    }
}

/// #7 `aws-backup-plan-coverage-and-jobs` (`ISM-1511`).
pub(crate) fn backup_plan_coverage_and_jobs(
    plans_by_region: &RegionalBackupPlans,
    plan_reads: &RegionalPlanReads,
    protected_by_region: &RegionalProtected,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Evaluation {
    let min_retention_days = settings.days(PLAN_BACKUP_MIN_RETENTION_DAYS.key);
    let max_job_age_days = settings.days(BACKUP_MAX_JOB_AGE_DAYS.key);

    let region_count = plans_by_region
        .len()
        .min(plan_reads.len())
        .min(protected_by_region.len());
    let mut total_plans: usize = 0;
    let mut total_protected: usize = 0;
    let mut any_list_error = false;
    let mut any_gap_or_unproven = false;
    let mut unconditional_failures: usize = 0;
    let mut min_finite_retention_days: Option<i64> = None;
    let mut oldest_completed_job: Option<DateTime<Utc>> = None;
    let mut verdicts = Vec::with_capacity(region_count);

    for (((region, plans_res), (_, region_read)), (_, protected_res)) in plans_by_region
        .iter()
        .zip(plan_reads.iter())
        .zip(protected_by_region.iter())
    {
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut read_any = false;

        let mut region_selections: Vec<&BackupSelection> = Vec::new();
        let mut region_plan_count: usize = 0;

        match plans_res {
            Err(error) => {
                any_list_error = true;
                gaps.push(Gap::call(BACKUP_PLANS_CALL, *error));
            }
            Ok(plans) => {
                read_any = true;
                for ((plan_id, plan_res), (_, sel_res)) in
                    plans.iter().zip(region_read.selections_by_plan.iter())
                {
                    if let Some(next) = total_plans.checked_add(1) {
                        total_plans = next;
                    }
                    if let Some(next) = region_plan_count.checked_add(1) {
                        region_plan_count = next;
                    }
                    match plan_res {
                        Err(error) => gaps.push(Gap::call_for(BACKUP_PLAN_CALL, plan_id, *error)),
                        Ok(plan) => {
                            if plan.rules.is_empty() {
                                unconditional_failures = unconditional_failures.saturating_add(1);
                                failures.push(format!(
                                    "Backup plan {} has no backup rules.",
                                    plan.name
                                ));
                            }
                            for rule in &plan.rules {
                                match rule.delete_after_days {
                                    None | Some(-1) => {} // indefinite retention
                                    Some(days) => {
                                        min_finite_retention_days =
                                            Some(match min_finite_retention_days {
                                                None => days,
                                                Some(prev) => prev.min(days),
                                            });
                                        if let Some(min_days) = min_retention_days
                                            && days < i64::from(min_days)
                                        {
                                            failures.push(format!(
                                                "Backup plan {} rule {} retains backups for {days} days, below the configured {min_days}-day minimum.",
                                                plan.name, rule.name
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    match sel_res {
                        Err(error) => {
                            gaps.push(Gap::call_for(BACKUP_SELECTIONS_CALL, plan_id, *error));
                        }
                        Ok(sels) => {
                            for (sel_id, sel) in sels {
                                match sel {
                                    Err(error) => gaps.push(Gap::call_for(
                                        BACKUP_SELECTION_CALL,
                                        sel_id,
                                        *error,
                                    )),
                                    Ok(selection) => region_selections.push(selection),
                                }
                            }
                        }
                    }
                }
            }
        }

        let protected = match protected_res {
            Err(error) => {
                any_list_error = true;
                gaps.push(Gap::call(BACKUP_PROTECTED_CALL, *error));
                None
            }
            Ok(list) => {
                read_any = true;
                Some(list)
            }
        };

        let jobs = match &region_read.jobs {
            Err(error) => {
                gaps.push(Gap::call(BACKUP_JOBS_CALL, *error));
                None
            }
            Ok(list) => {
                read_any = true;
                Some(list)
            }
        };

        // Pick latest finished backup job per resource ARN.
        let mut latest_job: BTreeMap<String, (&str, Option<DateTime<Utc>>)> = BTreeMap::new();
        if let Some(job_list) = jobs {
            for job in job_list {
                let Some(state_raw) = job.state.as_deref() else {
                    continue;
                };
                let state_norm = normalize_token(state_raw);
                if !matches!(
                    state_norm.as_str(),
                    "completed" | "failed" | "expired" | "aborted" | "partial"
                ) {
                    continue;
                }
                let ts = job.completion_date.or(job.creation_date);
                let key = normalize_token(&job.resource_arn);
                let replace = match latest_job.get(&key) {
                    None => true,
                    Some((_, prev_ts)) => ts > *prev_ts,
                };
                if replace {
                    latest_job.insert(key, (state_raw, ts));
                }
            }
        }

        let mut region_protected_count: usize = 0;
        if let Some(resources) = protected {
            for res in resources {
                if let Some(next) = total_protected.checked_add(1) {
                    total_protected = next;
                }
                if let Some(next) = region_protected_count.checked_add(1) {
                    region_protected_count = next;
                }
                let key = normalize_token(&res.arn);
                let short = res.arn.rsplit([':', '/']).next().unwrap_or(&res.arn);
                let mut covered = false;
                let mut conditional = false;
                let mut excluded = false;
                for sel in &region_selections {
                    match evaluate_selection_for_arn(sel, &res.arn) {
                        SelectionCoverage::Covered => covered = true,
                        SelectionCoverage::Conditional => conditional = true,
                        SelectionCoverage::Excluded => excluded = true,
                        SelectionCoverage::NotMatched => {}
                    }
                }
                if !covered {
                    if conditional {
                        unproven.push(format!(
                            "Protected resource {short} relies on tag or condition backup selection rules that cannot be resolved without reading resource tags."
                        ));
                    } else if excluded {
                        unconditional_failures = unconditional_failures.saturating_add(1);
                        failures.push(format!(
                            "Protected resource {short} is excluded by a backup selection NotResources rule."
                        ));
                    } else {
                        unconditional_failures = unconditional_failures.saturating_add(1);
                        failures.push(format!(
                            "Protected resource {short} is not covered by any active AWS Backup plan selection."
                        ));
                    }
                }
                if jobs.is_some() {
                    match latest_job.get(&key) {
                        None => unproven.push(format!(
                            "Protected resource {short} has no finished backup job within AWS Backup's 30-day job history."
                        )),
                        Some((state, ts)) => {
                            let state_norm = normalize_token(state);
                            if state_norm != "completed" {
                                unconditional_failures = unconditional_failures.saturating_add(1);
                                failures.push(format!(
                                    "Protected resource {short}'s latest finished backup job ended with state {state}."
                                ));
                            } else {
                                match ts {
                                    None => unproven.push(format!(
                                        "Completed backup job for {short} omitted completion and creation timestamps."
                                    )),
                                    Some(job_finished_at) if *job_finished_at > finished_at => {
                                        unproven.push(format!(
                                            "Completed backup job for {short} reported a future or invalid timestamp."
                                        ));
                                    }
                                    Some(job_finished_at) => {
                                        oldest_completed_job = Some(match oldest_completed_job {
                                            None => *job_finished_at,
                                            Some(prev) => prev.min(*job_finished_at),
                                        });
                                        if let Some(max_age) = max_job_age_days {
                                            match exceeds_days_checked(
                                                finished_at,
                                                *job_finished_at,
                                                i64::from(max_age),
                                            ) {
                                                Some(true) => failures.push(format!(
                                                    "Latest completed backup job for {short} is older than the configured {max_age}-day limit."
                                                )),
                                                Some(false) => {}
                                                None => unproven.push(format!(
                                                    "Completed backup job for {short} reported a future or invalid timestamp."
                                                )),
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if !gaps.is_empty() || !unproven.is_empty() {
            any_gap_or_unproven = true;
        }
        let passes = if region_plan_count == 0 && region_protected_count == 0 {
            "No AWS Backup plan or protected resource in this Region.".to_owned()
        } else {
            format!(
                "{} and {} verified with retention and recent completed jobs.",
                counted(region_plan_count, "backup plan"),
                counted(region_protected_count, "protected resource")
            )
        };
        verdicts.push((
            region.clone(),
            settle_region(failures, unproven, gaps, read_any, passes),
        ));
    }

    let mut eval = regional(
        "AWS Backup plan coverage and jobs",
        "AWS Backup ListBackupPlans, GetBackupPlan, ListBackupSelections, GetBackupSelection, ListProtectedResources and ListBackupJobs",
        verdicts,
    );
    if min_retention_days.is_none() {
        eval = downgrade_missing_setting(
            eval,
            "backup-min-retention-days",
            "Minimum backup retention",
            &test_settings::missing_setting_detail(&PLAN_BACKUP_MIN_RETENTION_DAYS),
        );
    }
    if max_job_age_days.is_none() {
        eval = downgrade_missing_setting(
            eval,
            "backup-max-job-age-days",
            "Maximum backup job age",
            &test_settings::missing_setting_detail(&BACKUP_MAX_JOB_AGE_DAYS),
        );
    }
    if min_retention_days.is_some()
        && max_job_age_days.is_some()
        && (total_plans == 0 || total_protected == 0)
        && !any_list_error
    {
        eval = downgrade_empty_pass(
            eval,
            "no-backup-plans",
            "AWS Backup plans and protected resources",
            "No AWS Backup plans or no protected resources exist in any selected Region.",
            BACKUP_PLANS_CALL,
        );
    }
    let inputs = BackupPlanCoverageInputs {
        region_count,
        total_plans,
        total_protected,
        any_list_error,
        any_gap_or_unproven,
        unconditional_failures,
        min_finite_retention_days,
        oldest_completed_job,
    };
    eval.with_judging(settings.clone(), to_judged_value(inputs))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RestoreJobOutcome {
    Passed,
    Failed,
    Unknown,
}

struct LatestRestoreJob {
    finish_ts: DateTime<Utc>,
    created_at: DateTime<Utc>,
    verdict: RestoreJobOutcome,
    detail: String,
}

/// #8 `aws-backup-restore-testing` (`ISM-1515`).
pub(crate) fn backup_restore_testing(
    protected_by_region: &RegionalProtected,
    restore_jobs_by_region: &RegionalRestoreJobs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Evaluation {
    let interval_days_setting = settings.days(RESTORE_TEST_INTERVAL_DAYS.key);
    let region_count = protected_by_region.len().min(restore_jobs_by_region.len());
    let mut total_protected: usize = 0;
    let mut any_list_error = false;
    let mut recorded_regions = Vec::with_capacity(region_count);
    let mut verdicts = Vec::with_capacity(region_count);

    for ((region, protected_res), (_, jobs_res)) in protected_by_region
        .iter()
        .zip(restore_jobs_by_region.iter())
    {
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut read_any = false;
        let mut region_unproven = false;

        let protected = match protected_res {
            Err(error) => {
                any_list_error = true;
                region_unproven = true;
                gaps.push(Gap::call(BACKUP_PROTECTED_CALL, *error));
                None
            }
            Ok(list) => {
                read_any = true;
                Some(list)
            }
        };
        let jobs = match jobs_res {
            Err(error) => {
                region_unproven = true;
                gaps.push(Gap::call(BACKUP_RESTORE_JOBS_CALL, *error));
                None
            }
            Ok(list) => {
                read_any = true;
                Some(list)
            }
        };

        let mut protected_types: BTreeSet<String> = BTreeSet::new();
        if let Some(resources) = protected {
            for res in resources {
                if let Some(next) = total_protected.checked_add(1) {
                    total_protected = next;
                }
                match res
                    .resource_type
                    .as_deref()
                    .map(normalize_token)
                    .filter(|s| !s.is_empty())
                {
                    Some(rt) => {
                        protected_types.insert(rt);
                    }
                    None => {
                        region_unproven = true;
                        if interval_days_setting.is_some() {
                            unproven.push(
                                "A protected resource from ListProtectedResources omitted ResourceType."
                                    .to_owned(),
                            );
                        }
                    }
                }
            }
        }

        let mut recorded_jobs = Vec::new();
        if let Some(job_list) = jobs {
            for job in job_list {
                let Some(created) = job.creation_date else {
                    region_unproven = true;
                    continue;
                };
                if created > finished_at {
                    region_unproven = true;
                    continue;
                }
                let finish_at = job.completion_date.unwrap_or(created);
                let future_completion = finish_at > finished_at;
                let resource_type = job
                    .resource_type
                    .as_deref()
                    .map(normalize_token)
                    .filter(|s| !s.is_empty());
                let status = job.status.as_deref().map(normalize_token);
                let validation = job.validation_status.as_deref().map(normalize_token);
                let kind = if matches!(validation.as_deref(), Some("failed" | "timed_out"))
                    || matches!(status.as_deref(), Some("failed" | "aborted"))
                {
                    RecordedRestoreKind::Failed
                } else if validation.as_deref() == Some("validating")
                    || matches!(status.as_deref(), Some("running" | "pending"))
                {
                    RecordedRestoreKind::InProgress
                } else if status.as_deref() == Some("completed")
                    && matches!(validation.as_deref(), None | Some("successful"))
                {
                    RecordedRestoreKind::Passed
                } else {
                    RecordedRestoreKind::Unknown
                };
                recorded_jobs.push(RecordedRestoreJob {
                    resource_type,
                    created_at: created,
                    finish_at,
                    future_completion,
                    kind,
                });
            }
        }

        recorded_regions.push(RecordedRestoreRegion {
            protected_types: protected_types.iter().cloned().collect(),
            jobs: recorded_jobs,
            jobs_read: jobs.is_some(),
            unproven: region_unproven,
        });

        let Some(interval_days) = interval_days_setting else {
            unproven.push(test_settings::missing_setting_detail(
                &RESTORE_TEST_INTERVAL_DAYS,
            ));
            verdicts.push((
                region.clone(),
                settle_region(failures, unproven, gaps, read_any, String::new()),
            ));
            continue;
        };

        if let Some(job_list) = jobs {
            let mut latest_finished: BTreeMap<String, LatestRestoreJob> = BTreeMap::new();
            let mut in_progress_types: BTreeSet<String> = BTreeSet::new();
            for job in job_list {
                let Some(created) = job.creation_date else {
                    unproven.push(format!("Restore job {} omitted CreationDate.", job.id));
                    continue;
                };
                match exceeds_days_checked(finished_at, created, i64::from(interval_days)) {
                    Some(true) => continue, // older than interval
                    Some(false) => {}
                    None => {
                        unproven.push(format!(
                            "Restore job {} reported a future or invalid CreationDate.",
                            job.id
                        ));
                        continue;
                    }
                }
                if let Some(completed) = job.completion_date
                    && completed > finished_at
                {
                    unproven.push(format!(
                        "Restore job {} reported a future CompletionDate.",
                        job.id
                    ));
                    continue;
                }
                let Some(rt) = job
                    .resource_type
                    .as_deref()
                    .map(normalize_token)
                    .filter(|s| !s.is_empty())
                else {
                    unproven.push(format!("Restore job {} omitted ResourceType.", job.id));
                    continue;
                };
                let status = job.status.as_deref().map(normalize_token);
                let validation = job.validation_status.as_deref().map(normalize_token);
                let (verdict, detail) = if matches!(
                    validation.as_deref(),
                    Some("failed" | "timed_out")
                ) {
                    (
                        RestoreJobOutcome::Failed,
                        format!(
                            "Newest restore job {} for resource type {rt} failed validation ({}).",
                            job.id,
                            job.validation_status.as_deref().unwrap_or("FAILED")
                        ),
                    )
                } else if matches!(status.as_deref(), Some("failed" | "aborted")) {
                    (
                        RestoreJobOutcome::Failed,
                        format!(
                            "Newest restore job {} for resource type {rt} ended with status {}.",
                            job.id,
                            job.status.as_deref().unwrap_or("FAILED")
                        ),
                    )
                } else if validation.as_deref() == Some("validating")
                    || matches!(status.as_deref(), Some("running" | "pending"))
                {
                    in_progress_types.insert(rt);
                    continue;
                } else if status.as_deref() == Some("completed")
                    && matches!(validation.as_deref(), None | Some("successful"))
                {
                    (RestoreJobOutcome::Passed, String::new())
                } else {
                    (
                        RestoreJobOutcome::Unknown,
                        format!(
                            "Newest restore job {} for resource type {rt} reported an undocumented status or validation state.",
                            job.id
                        ),
                    )
                };
                let finish_ts = job.completion_date.unwrap_or(created);
                let replace = match latest_finished.get(&rt) {
                    None => true,
                    Some(prev) => {
                        match (finish_ts, created).cmp(&(prev.finish_ts, prev.created_at)) {
                            Ordering::Greater => true,
                            Ordering::Equal => {
                                prev.verdict == RestoreJobOutcome::Passed
                                    && verdict != RestoreJobOutcome::Passed
                            }
                            Ordering::Less => false,
                        }
                    }
                };
                if replace {
                    latest_finished.insert(
                        rt,
                        LatestRestoreJob {
                            finish_ts,
                            created_at: created,
                            verdict,
                            detail,
                        },
                    );
                }
            }
            for rt in &protected_types {
                match latest_finished.get(rt) {
                    Some(latest) if latest.verdict == RestoreJobOutcome::Passed => {}
                    Some(latest) if latest.verdict == RestoreJobOutcome::Failed => {
                        failures.push(latest.detail.clone());
                    }
                    Some(latest) => {
                        unproven.push(latest.detail.clone());
                    }
                    None if in_progress_types.contains(rt) => {
                        unproven.push(format!(
                            "Protected resource type {rt} has a restore job still running or validating within the last {interval_days} days."
                        ));
                    }
                    None => {
                        failures.push(format!(
                            "Protected resource type {rt} has no completed and validated restore job within the last {interval_days} days."
                        ));
                    }
                }
            }
        }
        let passes = if protected_types.is_empty() {
            "No protected resource in this Region.".to_owned()
        } else {
            format!(
                "{} verified with completed restore jobs within {interval_days} days.",
                counted(protected_types.len(), "protected resource type")
            )
        };
        verdicts.push((
            region.clone(),
            settle_region(failures, unproven, gaps, read_any, passes),
        ));
    }

    let mut eval = regional(
        "AWS Backup restore testing",
        "AWS Backup ListProtectedResources and ListRestoreJobs",
        verdicts,
    );
    if interval_days_setting.is_none() && eval.outcome == Outcome::InsufficientEvidence {
        eval = eval.setting_not_set(true);
    }
    if interval_days_setting.is_some() && total_protected == 0 && !any_list_error {
        eval = downgrade_empty_pass(
            eval,
            "no-protected-resources",
            "AWS Backup protected resources",
            "No protected AWS Backup resources exist in any selected Region.",
            BACKUP_PROTECTED_CALL,
        );
    }
    let inputs = BackupRestoreTestingInputs {
        total_protected,
        any_list_error,
        regions: recorded_regions,
    };
    eval.with_judging(settings.clone(), to_judged_value(inputs))
}

/// #9 `aws-backup-vault-lock-immutability` (`ISM-1708`).
pub(crate) fn backup_vault_lock_immutability(
    vault_details: &RegionalVaultDetails,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Evaluation {
    let min_retention_days = settings.days(VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS.key);
    let region_count = vault_details.len();
    let mut total_vaults: usize = 0;
    let mut any_list_error = false;
    let mut any_gap_or_unproven = false;
    let mut unconditional_failures: usize = 0;
    let mut latest_lock_date: Option<DateTime<Utc>> = None;
    let mut min_vault_retention_days: Option<i64> = None;
    let mut any_missing_min_retention = false;
    let mut verdicts = Vec::with_capacity(region_count);

    for (region, vaults_res) in vault_details {
        let list = match vaults_res {
            Err(error) => {
                any_list_error = true;
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Unread(*error, BACKUP_VAULTS_CALL.to_owned()),
                ));
                continue;
            }
            Ok(list) => list,
        };
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();

        for (name, desc_res) in list {
            if let Some(next) = total_vaults.checked_add(1) {
                total_vaults = next;
            }
            let vault = match desc_res {
                Err(error) => {
                    gaps.push(Gap::call_for(BACKUP_VAULT_DESCRIBE_CALL, name, *error));
                    continue;
                }
                Ok(v) => v,
            };
            let vtype = vault.vault_type.as_deref().map(normalize_token);
            if vtype.as_deref() == Some("logically_air_gapped_backup_vault") {
                match vault.vault_state.as_deref().map(normalize_token).as_deref() {
                    Some("available") => {}
                    Some("creating") => {
                        unproven.push(format!(
                            "Logically air-gapped vault {} is still CREATING.",
                            vault.name
                        ));
                        continue;
                    }
                    Some("failed") => {
                        unconditional_failures = unconditional_failures.saturating_add(1);
                        failures.push(format!(
                            "Logically air-gapped vault {} is in FAILED state.",
                            vault.name
                        ));
                        continue;
                    }
                    _ => {
                        unproven.push(format!(
                            "Logically air-gapped vault {} reported an undocumented or missing VaultState.",
                            vault.name
                        ));
                        continue;
                    }
                }
            } else {
                match vault.locked {
                    Some(false) => {
                        unconditional_failures = unconditional_failures.saturating_add(1);
                        failures.push(format!(
                            "Backup vault {} does not have Vault Lock enabled.",
                            vault.name
                        ));
                        continue;
                    }
                    Some(true) => match vault.lock_date {
                        None => {
                            unconditional_failures = unconditional_failures.saturating_add(1);
                            failures.push(format!(
                                "Backup vault {} is locked in Governance mode (no LockDate), which backup administrators can remove.",
                                vault.name
                            ));
                            continue;
                        }
                        Some(lock_date) => {
                            latest_lock_date = Some(match latest_lock_date {
                                None => lock_date,
                                Some(prev) => prev.max(lock_date),
                            });
                            if lock_date > finished_at {
                                failures.push(format!(
                                    "Backup vault {} is still inside its changeable Vault Lock grace period until {}.",
                                    vault.name,
                                    lock_date.to_rfc3339()
                                ));
                                continue;
                            }
                        }
                    },
                    None => {
                        unproven.push(format!(
                            "DescribeBackupVault did not report Locked state for vault {}.",
                            vault.name
                        ));
                        continue;
                    }
                }
            }
            match vault.min_retention_days {
                Some(days) => {
                    min_vault_retention_days = Some(match min_vault_retention_days {
                        None => days,
                        Some(prev) => prev.min(days),
                    });
                    if let Some(min_days) = min_retention_days
                        && days < i64::from(min_days)
                    {
                        failures.push(format!(
                            "Backup vault {} enforces minimum retention of {days} days, below the configured {min_days}-day minimum.",
                            vault.name
                        ));
                    }
                }
                None => {
                    any_missing_min_retention = true;
                    if let Some(min_days) = min_retention_days {
                        failures.push(format!(
                            "Backup vault {} lock enforces no minimum retention (no MinRetentionDays configured), below the configured {min_days}-day minimum.",
                            vault.name
                        ));
                    }
                }
            }
        }
        if !gaps.is_empty() || !unproven.is_empty() {
            any_gap_or_unproven = true;
        }
        let passes = if list.is_empty() {
            "No backup vault in this Region.".to_owned()
        } else {
            format!(
                "{} locked with irreversible Compliance-mode immutability.",
                counted(list.len(), "backup vault")
            )
        };
        verdicts.push((
            region.clone(),
            settle_region(failures, unproven, gaps, true, passes),
        ));
    }

    let mut eval = regional(
        "AWS Backup Vault Lock immutability",
        "AWS Backup ListBackupVaults and DescribeBackupVault",
        verdicts,
    );
    if min_retention_days.is_none() {
        eval = downgrade_missing_setting(
            eval,
            "vault-lock-min-retention-days",
            "Minimum backup retention",
            &test_settings::missing_setting_detail(&VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS),
        );
    } else if total_vaults == 0 && !any_list_error {
        eval = downgrade_empty_pass(
            eval,
            "no-backup-vaults",
            "AWS Backup vaults",
            "No AWS Backup vaults exist in any selected Region.",
            BACKUP_VAULTS_CALL,
        );
    }
    let inputs = BackupVaultLockInputs {
        region_count,
        total_vaults,
        any_list_error,
        any_gap_or_unproven,
        unconditional_failures,
        latest_lock_date,
        min_vault_retention_days,
        any_missing_min_retention,
    };
    eval.with_judging(settings.clone(), to_judged_value(inputs))
}

/// Parses `arn:{partition}:backup:{region}:{account}:backup-vault:{name}` into `(region, account, name)`.
fn parse_backup_vault_arn(arn: &str) -> Option<(&str, &str, &str)> {
    let parts: Vec<&str> = arn.splitn(7, ':').collect();
    if parts.len() != 7 || parts[0] != "arn" || parts[2] != "backup" || parts[5] != "backup-vault" {
        return None;
    }
    if parts[3].is_empty() || parts[4].is_empty() || parts[6].is_empty() {
        return None;
    }
    Some((parts[3], parts[4], parts[6]))
}

/// #10 `aws-backup-vault-security-and-resilience` (`ISM-1811`).
pub(crate) async fn backup_vault_security_and_resilience<S: Source>(
    source: &S,
    vault_details: &RegionalVaultDetails,
    plans_by_region: &RegionalBackupPlans,
    settings: &Settings,
    deadline: Instant,
) -> Evaluation {
    let resilience_mode = settings
        .label(BACKUP_RESILIENCE_MODE.key)
        .and_then(|raw| BackupResilienceMode::parse(&raw));
    let require_cmk = test_settings::parse_bool_setting(settings, BACKUP_REQUIRE_CMK.key);

    let region_count = vault_details.len().min(plans_by_region.len());
    let mut total_vaults: usize = 0;
    let mut total_plans: usize = 0;
    let mut any_list_error = false;
    let mut any_gap = false;
    let mut unencrypted_vaults: usize = 0;
    let mut unencrypted_recovery_points: usize = 0;
    let mut non_cmk_vaults: usize = 0;
    let mut missing_key_type_vaults: usize = 0;
    let mut empty_plans: usize = 0;
    let mut rule_profiles: BTreeSet<RecordedPlanRuleResilience> = BTreeSet::new();

    let mut air_gapped_vaults: BTreeSet<(String, String)> = BTreeSet::new();
    let mut inspected_regions: BTreeSet<String> = BTreeSet::new();
    let mut undescribed_vaults: BTreeSet<(String, String)> = BTreeSet::new();
    for (region, vaults_res) in vault_details {
        if let Ok(list) = vaults_res {
            let region_norm = normalize_token(region);
            inspected_regions.insert(region_norm.clone());
            for (name, desc_res) in list {
                match desc_res {
                    Ok(vault) => {
                        if vault.vault_type.as_deref().is_some_and(|t| {
                            normalize_token(t) == "logically_air_gapped_backup_vault"
                        }) && vault
                            .vault_state
                            .as_deref()
                            .is_some_and(|s| normalize_token(s) == "available")
                        {
                            air_gapped_vaults
                                .insert((region_norm.clone(), normalize_token(&vault.name)));
                        }
                    }
                    Err(_) => {
                        undescribed_vaults.insert((region_norm.clone(), normalize_token(name)));
                    }
                }
            }
        }
    }
    let mut verdicts = Vec::with_capacity(region_count);

    for ((region, vaults_res), (_, plans_res)) in vault_details.iter().zip(plans_by_region.iter()) {
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut read_any = false;
        let mut region_vault_count: usize = 0;
        let mut region_plan_count: usize = 0;

        match vaults_res {
            Err(error) => {
                any_list_error = true;
                gaps.push(Gap::call(BACKUP_VAULTS_CALL, *error));
            }
            Ok(list) => {
                read_any = true;
                for (name, desc_res) in list {
                    if let Some(next) = total_vaults.checked_add(1) {
                        total_vaults = next;
                    }
                    if let Some(next) = region_vault_count.checked_add(1) {
                        region_vault_count = next;
                    }
                    match desc_res {
                        Err(error) => {
                            gaps.push(Gap::call_for(BACKUP_VAULT_DESCRIBE_CALL, name, *error));
                        }
                        Ok(vault) => {
                            if vault.encryption_key_arn.is_none() {
                                unencrypted_vaults = unencrypted_vaults.saturating_add(1);
                                failures.push(format!(
                                    "Backup vault {} has no encryption key configured.",
                                    vault.name
                                ));
                            } else {
                                match vault
                                    .encryption_key_type
                                    .as_deref()
                                    .map(normalize_token)
                                    .as_deref()
                                {
                                    Some("customer_managed_kms_key") => {}
                                    Some(other) => {
                                        non_cmk_vaults = non_cmk_vaults.saturating_add(1);
                                        if require_cmk == Some(true) {
                                            failures.push(format!(
                                                "Backup vault {} uses {other} instead of a customer-managed KMS key.",
                                                vault.name
                                            ));
                                        }
                                    }
                                    None => {
                                        missing_key_type_vaults =
                                            missing_key_type_vaults.saturating_add(1);
                                        if require_cmk == Some(true) {
                                            unproven.push(format!(
                                                "DescribeBackupVault did not report EncryptionKeyType for vault {}.",
                                                vault.name
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    match by(
                        deadline,
                        all_pages(|token| source.recovery_points(region, name, token)),
                    )
                    .await
                    {
                        Err(error) => {
                            gaps.push(Gap::call_for(
                                RECOVERY_POINTS_CALL,
                                &format!("vault {name}"),
                                error,
                            ));
                        }
                        Ok(points) => {
                            for point in points.iter().filter(|p| !p.encrypted) {
                                unencrypted_recovery_points =
                                    unencrypted_recovery_points.saturating_add(1);
                                failures.push(format!(
                                    "Recovery point {} in vault {name} is not encrypted.",
                                    point.id
                                ));
                            }
                        }
                    }
                }
            }
        }

        match plans_res {
            Err(error) => {
                any_list_error = true;
                gaps.push(Gap::call(BACKUP_PLANS_CALL, *error));
            }
            Ok(plans) => {
                read_any = true;
                for (plan_id, plan_res) in plans {
                    if let Some(next) = total_plans.checked_add(1) {
                        total_plans = next;
                    }
                    if let Some(next) = region_plan_count.checked_add(1) {
                        region_plan_count = next;
                    }
                    let plan = match plan_res {
                        Err(error) => {
                            gaps.push(Gap::call_for(BACKUP_PLAN_CALL, plan_id, *error));
                            continue;
                        }
                        Ok(p) => p,
                    };
                    if plan.rules.is_empty() {
                        empty_plans = empty_plans.saturating_add(1);
                        if let Some(mode) = resilience_mode {
                            failures.push(format!(
                                "Backup plan {} has no backup rules to satisfy the configured backup resilience policy ({}).",
                                plan.name,
                                mode.as_str()
                            ));
                        }
                        continue;
                    }
                    for rule in &plan.rules {
                        let target_air_gapped = air_gapped_vaults.contains(&(
                            normalize_token(region),
                            normalize_token(&rule.target_vault),
                        ));
                        let mut has_cross_region = false;
                        let mut has_cross_account = false;
                        let mut has_air_gapped_copy = false;
                        let mut has_unverified_air_gapped_copy = false;
                        let mut bad_arn = false;
                        for dest_arn in &rule.copy_destinations {
                            match parse_backup_vault_arn(dest_arn) {
                                Some((dest_region, dest_account, dest_name)) => {
                                    if !dest_region.eq_ignore_ascii_case(region) {
                                        has_cross_region = true;
                                    }
                                    if dest_account != source.account_id() {
                                        has_cross_account = true;
                                        has_unverified_air_gapped_copy = true;
                                    } else {
                                        let dest_key = (
                                            normalize_token(dest_region),
                                            normalize_token(dest_name),
                                        );
                                        if air_gapped_vaults.contains(&dest_key) {
                                            has_air_gapped_copy = true;
                                        } else if !inspected_regions.contains(&dest_key.0)
                                            || undescribed_vaults.contains(&dest_key)
                                        {
                                            has_unverified_air_gapped_copy = true;
                                        }
                                    }
                                }
                                None => {
                                    bad_arn = true;
                                    if resilience_mode.is_some() {
                                        unproven.push(format!(
                                            "Backup plan {} rule {} contains an unparseable CopyAction destination vault ARN.",
                                            plan.name, rule.name
                                        ));
                                    }
                                }
                            }
                        }
                        rule_profiles.insert(RecordedPlanRuleResilience {
                            target_air_gapped,
                            has_cross_region,
                            has_cross_account,
                            has_air_gapped_copy,
                            has_unverified_air_gapped_copy,
                            has_bad_arn: bad_arn,
                        });
                        let Some(mode) = resilience_mode else {
                            continue;
                        };
                        let satisfies = match mode {
                            BackupResilienceMode::CrossRegion => has_cross_region,
                            BackupResilienceMode::CrossAccount => has_cross_account,
                            BackupResilienceMode::CrossRegionOrAccount => {
                                has_cross_region
                                    || has_cross_account
                                    || target_air_gapped
                                    || has_air_gapped_copy
                            }
                            BackupResilienceMode::AirGapped => {
                                target_air_gapped || has_air_gapped_copy
                            }
                        };
                        if !satisfies && !bad_arn {
                            if mode == BackupResilienceMode::AirGapped && has_cross_account {
                                unproven.push(format!(
                                    "Backup plan {} rule {} copies to a vault in another AWS account whose logically air-gapped vault type cannot be verified from this account.",
                                    plan.name, rule.name
                                ));
                            } else if mode == BackupResilienceMode::AirGapped
                                && has_unverified_air_gapped_copy
                            {
                                unproven.push(format!(
                                    "Backup plan {} rule {} copies to a vault in an uninspected Region or unreadable vault whose logically air-gapped type cannot be verified.",
                                    plan.name, rule.name
                                ));
                            } else {
                                failures.push(format!(
                                    "Backup plan {} rule {} does not meet the configured backup resilience policy ({}).",
                                    plan.name,
                                    rule.name,
                                    mode.as_str()
                                ));
                            }
                        }
                    }
                }
            }
        }
        if !gaps.is_empty() {
            any_gap = true;
        }
        let passes = if region_vault_count == 0 && region_plan_count == 0 {
            "No AWS Backup vault or plan in this Region.".to_owned()
        } else {
            format!(
                "{} and {} verified encrypted and resilient.",
                counted(region_vault_count, "backup vault"),
                counted(region_plan_count, "backup plan")
            )
        };
        verdicts.push((
            region.clone(),
            settle_region(failures, unproven, gaps, read_any, passes),
        ));
    }

    let mut eval = regional(
        "AWS Backup vault security and resilience",
        "AWS Backup ListBackupVaults, DescribeBackupVault, ListRecoveryPointsByBackupVault, ListBackupPlans and GetBackupPlan",
        verdicts,
    );
    if resilience_mode.is_none() {
        eval = downgrade_missing_setting(
            eval,
            "backup-resilience-mode",
            "Backup resilience mode",
            &test_settings::missing_setting_detail(&BACKUP_RESILIENCE_MODE),
        );
    }
    if require_cmk.is_none() {
        eval = downgrade_missing_setting(
            eval,
            "backup-require-cmk",
            "Require customer-managed KMS key",
            &test_settings::missing_setting_detail(&BACKUP_REQUIRE_CMK),
        );
    }
    if resilience_mode.is_some()
        && require_cmk.is_some()
        && (total_vaults == 0 || total_plans == 0)
        && !any_list_error
    {
        eval = downgrade_empty_pass(
            eval,
            "no-backup-vaults-or-plans",
            "AWS Backup vaults and plans",
            "At least one AWS Backup vault and backup plan must exist in the selected Regions.",
            BACKUP_VAULTS_CALL,
        );
    }
    let inputs = BackupVaultResilienceInputs {
        region_count,
        total_vaults,
        total_plans,
        any_list_error,
        any_gap,
        unencrypted_vaults,
        unencrypted_recovery_points,
        non_cmk_vaults,
        missing_key_type_vaults,
        empty_plans,
        rule_profiles: rule_profiles.into_iter().collect(),
    };
    eval.with_judging(settings.clone(), to_judged_value(inputs))
}

/// #12 `aws-s3-object-lock-compliance` (`ISM-1708`).
pub(crate) async fn s3_object_lock_compliance<S: Source>(
    source: &S,
    settings: &Settings,
    deadline: Instant,
) -> Evaluation {
    let target_buckets: &[String] = match settings.get(S3_BACKUP_BUCKETS.key).map(|s| &s.state) {
        Some(State::None) => {
            return Evaluation::account(
                Outcome::NotApplicable,
                vec![fact(
                    "s3-backup-buckets",
                    "S3 backup buckets",
                    "Confirmed that no Amazon S3 buckets store backups for this workspace.",
                    "Test settings",
                )],
            )
            .with_judging(
                settings.clone(),
                to_judged_value(S3ObjectLockInputs::default()),
            );
        }
        Some(State::Operator {
            value: SettingValue::Names { names },
        }) => names.as_slice(),
        _ => {
            return Evaluation::account(
                Outcome::InsufficientEvidence,
                vec![fact(
                    "s3-backup-buckets",
                    "S3 backup buckets",
                    test_settings::missing_setting_detail(&S3_BACKUP_BUCKETS),
                    "Test settings",
                )],
            )
            .setting_not_set(false)
            .with_judging(
                settings.clone(),
                to_judged_value(S3ObjectLockInputs::default()),
            );
        }
    };
    let listed = match by(deadline, all_pages(|token| source.s3_buckets(token))).await {
        Ok(buckets) => buckets,
        Err(error) => {
            return Evaluation::unreadable(S3_LIST_BUCKETS_CALL, error).with_judging(
                settings.clone(),
                unreadable_judged(rules::S3_OBJECT_LOCK_COMPLIANCE.id, S3_LIST_BUCKETS_CALL)
                    .expect("S3_OBJECT_LOCK_COMPLIANCE is a judged rule"),
            );
        }
    };
    let by_name: BTreeMap<String, Option<String>> = listed
        .into_iter()
        .map(|b| (normalize_token(&b.name), b.region))
        .collect();
    let min_retention_days = settings.days(S3_OBJECT_LOCK_MIN_RETENTION_DAYS.key);

    let mut failures = Vec::new();
    let mut unproven = Vec::new();
    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();
    let mut recorded_buckets = Vec::with_capacity(target_buckets.len());

    for raw_bucket in target_buckets {
        let bucket = normalize_token(raw_bucket);
        let Some(bucket_region) = by_name.get(&bucket) else {
            unproven.push(format!(
                "Configured S3 backup bucket {bucket} was not found in S3 ListBuckets."
            ));
            facts.push(fact(
                format!("bucket-{bucket}"),
                format!("S3 bucket {bucket}"),
                format!("Bucket {bucket} was not returned by S3 ListBuckets."),
                S3_LIST_BUCKETS_CALL,
            ));
            recorded_buckets.push(RecordedS3Bucket {
                name: raw_bucket.clone(),
                lock: RecordedBucketLock::Unproven,
            });
            continue;
        };
        match by(
            deadline,
            source.s3_object_lock(&bucket, bucket_region.as_deref()),
        )
        .await
        {
            Err(error) => {
                coverage = coverage.and(true, error.reason());
                unproven.push(format!(
                    "{S3_OBJECT_LOCK_CALL} for bucket {bucket} {}.",
                    error.describe()
                ));
                facts.push(fact(
                    format!("bucket-{bucket}"),
                    format!("S3 bucket {bucket}"),
                    format!(
                        "{S3_OBJECT_LOCK_CALL} for bucket {bucket} {}.",
                        error.describe()
                    ),
                    S3_OBJECT_LOCK_CALL,
                ));
                recorded_buckets.push(RecordedS3Bucket {
                    name: raw_bucket.clone(),
                    lock: RecordedBucketLock::Unproven,
                });
            }
            Ok(S3ObjectLockRead::BucketNotFound) => {
                unproven.push(format!(
                    "S3 bucket {bucket} returned NoSuchBucket when reading Object Lock."
                ));
                facts.push(fact(
                    format!("bucket-{bucket}"),
                    format!("S3 bucket {bucket}"),
                    format!("Bucket {bucket} was not found when reading Object Lock."),
                    S3_OBJECT_LOCK_CALL,
                ));
                recorded_buckets.push(RecordedS3Bucket {
                    name: raw_bucket.clone(),
                    lock: RecordedBucketLock::Unproven,
                });
            }
            Ok(S3ObjectLockRead::NotConfigured) => {
                let msg = format!("S3 bucket {bucket} does not have Object Lock configured.");
                failures.push(msg.clone());
                facts.push(fact(
                    format!("bucket-{bucket}"),
                    format!("S3 bucket {bucket}"),
                    msg,
                    S3_OBJECT_LOCK_CALL,
                ));
                recorded_buckets.push(RecordedS3Bucket {
                    name: raw_bucket.clone(),
                    lock: RecordedBucketLock::Failed,
                });
            }
            Ok(S3ObjectLockRead::Configured(cfg)) => {
                let enabled_ok = cfg
                    .enabled
                    .as_deref()
                    .is_some_and(|e| normalize_token(e) == "enabled");
                if !enabled_ok {
                    let msg = format!(
                        "S3 bucket {bucket} has ObjectLockEnabled {}.",
                        cfg.enabled.as_deref().unwrap_or("missing")
                    );
                    failures.push(msg.clone());
                    facts.push(fact(
                        format!("bucket-{bucket}"),
                        format!("S3 bucket {bucket}"),
                        msg,
                        S3_OBJECT_LOCK_CALL,
                    ));
                    recorded_buckets.push(RecordedS3Bucket {
                        name: raw_bucket.clone(),
                        lock: RecordedBucketLock::Failed,
                    });
                    continue;
                }
                match cfg.mode.as_deref().map(normalize_token).as_deref() {
                    Some("compliance") => match s3_retention_days_checked(cfg.days, cfg.years) {
                        None => {
                            let msg = format!(
                                "S3 bucket {bucket} uses COMPLIANCE mode without a valid positive default retention period."
                            );
                            failures.push(msg.clone());
                            facts.push(fact(
                                format!("bucket-{bucket}"),
                                format!("S3 bucket {bucket}"),
                                msg,
                                S3_OBJECT_LOCK_CALL,
                            ));
                            recorded_buckets.push(RecordedS3Bucket {
                                name: raw_bucket.clone(),
                                lock: RecordedBucketLock::Failed,
                            });
                        }
                        Some(days) => {
                            recorded_buckets.push(RecordedS3Bucket {
                                name: raw_bucket.clone(),
                                lock: RecordedBucketLock::Compliant {
                                    retention_days: days,
                                },
                            });
                            if let Some(min_days) = min_retention_days
                                && days < i64::from(min_days)
                            {
                                let msg = format!(
                                    "S3 bucket {bucket} COMPLIANCE default retention is {days} days, below the configured {min_days}-day minimum."
                                );
                                failures.push(msg.clone());
                                facts.push(fact(
                                    format!("bucket-{bucket}"),
                                    format!("S3 bucket {bucket}"),
                                    msg,
                                    S3_OBJECT_LOCK_CALL,
                                ));
                            } else {
                                facts.push(fact(
                                    format!("bucket-{bucket}"),
                                    format!("S3 bucket {bucket}"),
                                    format!(
                                        "Object Lock Enabled with COMPLIANCE mode ({days} days default retention)."
                                    ),
                                    S3_OBJECT_LOCK_CALL,
                                ));
                            }
                        }
                    },
                    Some("governance") => {
                        let msg = format!(
                            "S3 bucket {bucket} uses GOVERNANCE Object Lock mode instead of COMPLIANCE mode."
                        );
                        failures.push(msg.clone());
                        facts.push(fact(
                            format!("bucket-{bucket}"),
                            format!("S3 bucket {bucket}"),
                            msg,
                            S3_OBJECT_LOCK_CALL,
                        ));
                        recorded_buckets.push(RecordedS3Bucket {
                            name: raw_bucket.clone(),
                            lock: RecordedBucketLock::Failed,
                        });
                    }
                    None => {
                        let msg = format!(
                            "S3 bucket {bucket} has Object Lock enabled without a DefaultRetention mode."
                        );
                        failures.push(msg.clone());
                        facts.push(fact(
                            format!("bucket-{bucket}"),
                            format!("S3 bucket {bucket}"),
                            msg,
                            S3_OBJECT_LOCK_CALL,
                        ));
                        recorded_buckets.push(RecordedS3Bucket {
                            name: raw_bucket.clone(),
                            lock: RecordedBucketLock::Failed,
                        });
                    }
                    Some(other) => {
                        let msg = format!(
                            "S3 bucket {bucket} reported an undocumented Object Lock mode: {other}."
                        );
                        unproven.push(msg.clone());
                        facts.push(fact(
                            format!("bucket-{bucket}"),
                            format!("S3 bucket {bucket}"),
                            msg,
                            S3_OBJECT_LOCK_CALL,
                        ));
                        recorded_buckets.push(RecordedS3Bucket {
                            name: raw_bucket.clone(),
                            lock: RecordedBucketLock::Unproven,
                        });
                    }
                }
            }
        }
    }

    if min_retention_days.is_none() {
        let detail = test_settings::missing_setting_detail(&S3_OBJECT_LOCK_MIN_RETENTION_DAYS);
        unproven.push(detail.clone());
        facts.push(fact(
            "s3-object-lock-min-retention-days",
            "Minimum S3 Object Lock retention",
            detail,
            "Test settings",
        ));
    }

    let outcome = if !failures.is_empty() {
        Outcome::Failed
    } else if !unproven.is_empty() || coverage != Coverage::complete() {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    if min_retention_days.is_none() && outcome == Outcome::InsufficientEvidence {
        let observed = coverage.state() != crate::connector_contract::CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
    }
    Evaluation {
        outcome,
        coverage,
        facts,
        unread: Vec::new(),
        settings: None,
        judged: None,
    }
    .with_judging(
        settings.clone(),
        to_judged_value(S3ObjectLockInputs {
            buckets: recorded_buckets,
        }),
    )
}
