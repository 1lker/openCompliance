//! Shared IAM identity-policy and S3 bucket-policy guard for log-tampering protection checks:
//! - `aws-cloudtrail-log-protection` (`ISM-1815`)
//! - `aws-cloudwatch-log-group-protection` (`ISM-1815`)
//!
//! Evaluates `iam:GetAccountAuthorizationDetails` snapshots (users, their groups, roles,
//! attached managed policies, and inline policies) and S3 bucket resource policies against
//! protected resource ARNs and approved log-administrator lists. Any missing or unparseable
//! policy document is reported as unread (`insufficient_evidence`), never silently skipped.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

pub(super) use super::policy_match::aws_partition;
use super::{
    Fact, Sentence, Weight, fact,
    iam::Authorizations,
    policy_match::{
        NegatedPrincipalArnDeny, StatementEffect, action_indices_to_mask_u16,
        allow_principal_is_approved, classify_negated_principal_arn_deny, compile_resource_pattern,
        deny_principal_is_wildcard, extract_allow_principals, json_string_list,
        parse_allow_principal_arn_condition, parse_policy_statements, parse_statement_effect,
        statement_label, statement_matching_action_indices, tokens_match_all_with_prefix,
        tokens_match_any_with_prefix, tokens_match_exact,
    },
};
use crate::{
    aws_connector::{
        essential_eight_constants::normalize_token,
        essential_eight_settings::{
            RecordedAllowPrincipal, RecordedIamLogHolder, RecordedVaultAllow,
            iam_arn_matches_principal, iam_principal_is_approved, vault_principal_is_approved,
        },
        source::{CallError, Principal},
    },
    connector_contract::Coverage,
};

/// AWS managed AdministratorAccess policy suffix (after partition).
const ADMINISTRATOR_ACCESS: &str = ":iam::aws:policy/AdministratorAccess";
const IAM_AUTH_CALL: &str = "IAM GetAccountAuthorizationDetails";

/// CloudTrail trail-modification and deletion IAM actions (lowercase).
///
/// Source: https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudtrail.html
pub(super) const CLOUDTRAIL_TAMPER_ACTIONS: &[&str] = &[
    "cloudtrail:deletetrail",
    "cloudtrail:stoplogging",
    "cloudtrail:updatetrail",
    "cloudtrail:puteventselectors",
    "cloudtrail:putinsightselectors",
];

/// S3 bucket-level log-protection weakening and deletion IAM actions (lowercase).
///
/// Source: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html
pub(super) const S3_BUCKET_TAMPER_ACTIONS: &[&str] = &[
    "s3:putbucketobjectlockconfiguration",
    "s3:putbucketversioning",
    "s3:putbucketpolicy",
    "s3:deletebucketpolicy",
    "s3:putbucketpublicaccessblock",
    "s3:deletebucket",
    "s3:putlifecycleconfiguration",
];

/// S3 object-level log-deletion and governance-bypass IAM actions (lowercase).
///
/// Source: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html
pub(super) const S3_OBJECT_TAMPER_ACTIONS: &[&str] = &[
    "s3:deleteobject",
    "s3:deleteobjectversion",
    "s3:bypassgovernanceretention",
];

/// CloudWatch Logs deletion, retention, and deletion-protection modification IAM actions
/// (lowercase).
///
/// Source: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html
pub(super) const CLOUDWATCH_LOGS_TAMPER_ACTIONS: &[&str] = &[
    "logs:deleteloggroup",
    "logs:deletelogstream",
    "logs:putloggroupdeletionprotection",
    "logs:putretentionpolicy",
    "logs:deleteretentionpolicy",
];

/// A protected resource ARN target matched against policy `Resource` / `NotResource` clauses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ProtectedResourceArn {
    /// Exact ARN (e.g., a CloudTrail trail ARN or an S3 bucket ARN).
    Exact(String),
    /// ARN prefix covering any child sub-resource (e.g., `arn:aws:s3:::bucket/` for objects
    /// inside an S3 bucket, or `arn:aws:logs:region:acct:log-group:/name:` for CloudWatch Logs
    /// `:*` / log streams).
    Prefix(String),
}

impl ProtectedResourceArn {
    fn partition(&self) -> Option<&str> {
        let raw = match self {
            Self::Exact(arn) | Self::Prefix(arn) => arn.as_str(),
        };
        let rest = raw.strip_prefix("arn:")?;
        let part = rest.split(':').next()?;
        (!part.is_empty()).then_some(part)
    }
}

/// One action-set + protected-resource group checked together in IAM identity policies.
#[derive(Clone, Debug)]
pub(super) struct ProtectedScope<'a> {
    pub(super) actions: &'a [&'a str],
    pub(super) resources: Vec<ProtectedResourceArn>,
}

/// Bitmask of S3 bucket-level and object-level tamper actions on one bucket.
///
/// Bit `i` of `bucket_actions` corresponds to [`S3_BUCKET_TAMPER_ACTIONS`]`[i]`;
/// bit `j` of `object_actions` corresponds to [`S3_OBJECT_TAMPER_ACTIONS`]`[j]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct BucketS3DenyMask {
    pub(super) bucket_actions: u16,
    pub(super) object_actions: u16,
}

impl BucketS3DenyMask {
    pub(super) fn is_empty(self) -> bool {
        self.bucket_actions == 0 && self.object_actions == 0
    }

    fn union(self, other: Self) -> Self {
        Self {
            bucket_actions: self.bucket_actions | other.bucket_actions,
            object_actions: self.object_actions | other.object_actions,
        }
    }

    fn subtract(self, other: Self) -> Self {
        Self {
            bucket_actions: self.bucket_actions & !other.bucket_actions,
            object_actions: self.object_actions & !other.object_actions,
        }
    }

    fn intersect(self, other: Self) -> Self {
        Self {
            bucket_actions: self.bucket_actions & other.bucket_actions,
            object_actions: self.object_actions & other.object_actions,
        }
    }

    fn bit_count(self) -> u32 {
        self.bucket_actions.count_ones() + self.object_actions.count_ones()
    }
}

/// S3 bucket-policy `Deny` statement scoped strictly via negated `aws:PrincipalArn` conditions
/// with exact (non-wildcard, non-variable) exempted ARN lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ScopedS3Deny {
    pub(super) exempt_arns: Vec<String>,
    pub(super) denied: BucketS3DenyMask,
}

/// Summary of qualifying S3 bucket-policy `Deny` statements on one protected bucket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct BucketS3DenySummary {
    pub(super) unconditional_s3_denies: BucketS3DenyMask,
    pub(super) conditional_principal_s3_denies: Vec<ScopedS3Deny>,
}

/// Result of inspecting every IAM user (with inherited groups) and role in [`Authorizations`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct IamLogGuardAnalysis {
    /// Deduplicated, sorted principals holding one or more tamper permissions on the protected
    /// resources, paired with a human-readable label (e.g. `user alice` or `role dev-ops`).
    pub(super) holders: Vec<(RecordedIamLogHolder, String)>,
    /// Managed/inline policies or groups that were missing or failed IAM JSON parsing.
    pub(super) unread_policies: Vec<String>,
    /// Synthetic `RecordedVaultAllow` entries required for offline replay soundness when one or
    /// more IAM principals were cleared via `ScopedS3Deny` bucket-policy statements.
    pub(super) synthetic_bucket_allows: Vec<RecordedVaultAllow>,
}

/// Result of evaluating the IAM log-administrator guard and rendering its trimmable [`Fact`].
pub(super) struct IamGuardOutcome {
    pub(super) iam_read: bool,
    pub(super) any_iam_policy_unread: bool,
    /// Ordered with unapproved witnesses first (when `approved_set` is `Some`), then
    /// deterministic `(kind, name)`.
    pub(super) iam_holders: Vec<RecordedIamLogHolder>,
    /// Synthetic `RecordedVaultAllow` entries required for offline replay soundness when IAM
    /// principals were cleared via `ScopedS3Deny` bucket-policy statements.
    pub(super) synthetic_bucket_allows: Vec<RecordedVaultAllow>,
    pub(super) fact: Fact,
}

/// Result of inspecting an S3 bucket policy for `Allow` statements granting destructive or
/// protection-weakening actions on the bucket or its log objects, plus qualifying `Deny`
/// statements that block tamper actions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct BucketPolicyGuardAnalysis {
    /// Compact replay records for every destructive `Allow` statement not unconditionally denied.
    pub(super) recorded_allows: Vec<RecordedVaultAllow>,
    /// Statements granting destructive access to principals outside `approved_admins`.
    pub(super) unauthorized: Vec<String>,
    /// Statements whose `aws:PrincipalArn` narrowing condition cannot be statically judged.
    pub(super) unjudged: Vec<String>,
    /// S3 bucket/object tamper actions denied to all principals unconditionally.
    pub(super) unconditional_s3_denies: BucketS3DenyMask,
    /// S3 denials scoped strictly via negated `aws:PrincipalArn` conditions with exact
    /// (non-wildcard, non-variable) exempted ARN lists.
    pub(super) conditional_principal_s3_denies: Vec<ScopedS3Deny>,
}

impl BucketPolicyGuardAnalysis {
    pub(super) fn s3_deny_summary(&self) -> BucketS3DenySummary {
        BucketS3DenySummary {
            unconditional_s3_denies: self.unconditional_s3_denies,
            conditional_principal_s3_denies: self.conditional_principal_s3_denies.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ProtectedPair {
    scope_idx: usize,
    action_idx: usize,
    resource_idx: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PolicyEffectSummary {
    allowed: BTreeSet<ProtectedPair>,
    unconditional_denied: BTreeSet<ProtectedPair>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum S3TargetAction {
    Bucket { bucket: String, bit: u16 },
    Object { bucket: String, bit: u16 },
}

fn target_matches_resource_patterns(
    target: &ProtectedResourceArn,
    resources: &[String],
    is_not_resource: bool,
    effect: StatementEffect,
    principal_account: Option<&str>,
) -> bool {
    let partition = target.partition();
    match (effect, target, is_not_resource) {
        // Allow + Resource: unresolved `${...}` becomes `*` (conservative match).
        (StatementEffect::Allow, ProtectedResourceArn::Exact(arn), false) => {
            resources.iter().any(|pat| {
                let compiled = compile_resource_pattern(pat.trim(), principal_account, partition);
                tokens_match_exact(&compiled.tokens, arn)
            })
        }
        (StatementEffect::Allow, ProtectedResourceArn::Prefix(prefix), false) => {
            resources.iter().any(|pat| {
                let compiled = compile_resource_pattern(pat.trim(), principal_account, partition);
                tokens_match_any_with_prefix(&compiled.tokens, prefix)
            })
        }
        // Allow + NotResource: pattern with unresolved `${...}` cannot prove exclusion, so target
        // stays in scope of Allow.
        (StatementEffect::Allow, ProtectedResourceArn::Exact(arn), true) => {
            !resources.iter().any(|pat| {
                let compiled = compile_resource_pattern(pat.trim(), principal_account, partition);
                !compiled.has_unresolved_var && tokens_match_exact(&compiled.tokens, arn)
            })
        }
        (StatementEffect::Allow, ProtectedResourceArn::Prefix(prefix), true) => {
            !resources.iter().any(|pat| {
                let compiled = compile_resource_pattern(pat.trim(), principal_account, partition);
                !compiled.has_unresolved_var
                    && tokens_match_all_with_prefix(&compiled.tokens, prefix)
            })
        }
        // Deny + Resource: unresolved `${...}` cannot prove denial; prefixes require full coverage.
        (StatementEffect::Deny, ProtectedResourceArn::Exact(arn), false) => {
            resources.iter().any(|pat| {
                let compiled = compile_resource_pattern(pat.trim(), principal_account, partition);
                !compiled.has_unresolved_var && tokens_match_exact(&compiled.tokens, arn)
            })
        }
        (StatementEffect::Deny, ProtectedResourceArn::Prefix(prefix), false) => {
            resources.iter().any(|pat| {
                let compiled = compile_resource_pattern(pat.trim(), principal_account, partition);
                !compiled.has_unresolved_var
                    && tokens_match_all_with_prefix(&compiled.tokens, prefix)
            })
        }
        // Deny + NotResource: any unresolved `${...}` or matching/overlapping NotResource prevents
        // Deny from cleanly covering the target.
        (StatementEffect::Deny, ProtectedResourceArn::Exact(arn), true) => {
            !resources.iter().any(|pat| {
                let compiled = compile_resource_pattern(pat.trim(), principal_account, partition);
                compiled.has_unresolved_var || tokens_match_exact(&compiled.tokens, arn)
            })
        }
        (StatementEffect::Deny, ProtectedResourceArn::Prefix(prefix), true) => {
            !resources.iter().any(|pat| {
                let compiled = compile_resource_pattern(pat.trim(), principal_account, partition);
                compiled.has_unresolved_var
                    || tokens_match_any_with_prefix(&compiled.tokens, prefix)
            })
        }
    }
}

fn is_unconditional_statement(obj: &Map<String, Value>) -> Option<bool> {
    match obj.get("Condition") {
        None => Some(true),
        Some(Value::Object(map)) => Some(map.is_empty()),
        Some(_) => None,
    }
}

/// Evaluates an IAM identity policy JSON document against `scopes`, recording both `Allow` pairs
/// (conservatively ignoring `Condition`) and unconditional `Deny` pairs (strictly absent or empty
/// `{}` `Condition`).
///
/// Returns `None` if the document is not valid IAM policy JSON (malformed JSON, missing or
/// invalid `Statement`, unknown `Effect`, missing/duplicate `Action`/`NotAction` or
/// `Resource`/`NotResource`, or non-object `Condition`).
fn iam_policy_effects(
    document: &str,
    scopes: &[ProtectedScope<'_>],
    account_id: &str,
) -> Option<PolicyEffectSummary> {
    let doc: Value = serde_json::from_str(document).ok()?;
    let statements = parse_policy_statements(&doc, true)?;
    let principal_account = (!account_id.is_empty()).then_some(account_id);
    let mut summary = PolicyEffectSummary::default();
    for obj in statements {
        let effect = parse_statement_effect(obj)?;
        let has_action = obj.contains_key("Action");
        let has_not_action = obj.contains_key("NotAction");
        if has_action == has_not_action {
            return None;
        }
        let actions = json_string_list(obj.get("Action"))?;
        let not_actions = json_string_list(obj.get("NotAction"))?;
        if (has_action && actions.is_empty()) || (has_not_action && not_actions.is_empty()) {
            return None;
        }

        let has_resource = obj.contains_key("Resource");
        let has_not_resource = obj.contains_key("NotResource");
        if has_resource == has_not_resource {
            return None;
        }
        let resources = json_string_list(obj.get("Resource"))?;
        let not_resources = json_string_list(obj.get("NotResource"))?;
        if (has_resource && resources.is_empty()) || (has_not_resource && not_resources.is_empty())
        {
            return None;
        }

        let unconditional = is_unconditional_statement(obj)?;
        if effect == StatementEffect::Deny && !unconditional {
            continue;
        }

        let res_list = if has_resource {
            &resources
        } else {
            &not_resources
        };
        for (scope_idx, scope) in scopes.iter().enumerate() {
            if scope.resources.is_empty() {
                continue;
            }
            let matched_actions = statement_matching_action_indices(
                &actions,
                &not_actions,
                has_action,
                scope.actions,
            );
            if matched_actions.is_empty() {
                continue;
            }
            for (resource_idx, target) in scope.resources.iter().enumerate() {
                if target_matches_resource_patterns(
                    target,
                    res_list,
                    has_not_resource,
                    effect,
                    principal_account,
                ) {
                    for &action_idx in &matched_actions {
                        let pair = ProtectedPair {
                            scope_idx,
                            action_idx,
                            resource_idx,
                        };
                        match effect {
                            StatementEffect::Allow => {
                                summary.allowed.insert(pair);
                            }
                            StatementEffect::Deny => {
                                summary.unconditional_denied.insert(pair);
                            }
                        }
                    }
                }
            }
        }
    }
    Some(summary)
}

fn add_all_scope_pairs(scopes: &[ProtectedScope<'_>], out: &mut BTreeSet<ProtectedPair>) {
    for (scope_idx, scope) in scopes.iter().enumerate() {
        for action_idx in 0..scope.actions.len() {
            for resource_idx in 0..scope.resources.len() {
                out.insert(ProtectedPair {
                    scope_idx,
                    action_idx,
                    resource_idx,
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_principal_policies(
    authorizations: &Authorizations,
    principal: &Principal,
    scopes: &[ProtectedScope<'_>],
    account_id: &str,
    through: &str,
    effects: &mut PolicyEffectSummary,
    unread: &mut Vec<String>,
) {
    for arn in &principal.attached {
        if arn.ends_with(ADMINISTRATOR_ACCESS) {
            add_all_scope_pairs(scopes, &mut effects.allowed);
            continue;
        }
        match authorizations
            .policy_document(arn)
            .and_then(|doc| iam_policy_effects(doc, scopes, account_id))
        {
            Some(found) => {
                effects.allowed.extend(found.allowed);
                effects
                    .unconditional_denied
                    .extend(found.unconditional_denied);
            }
            None => unread.push(format!(
                "{}{through}",
                arn.rsplit('/').next().unwrap_or(arn)
            )),
        }
    }
    for inline in &principal.inline {
        match iam_policy_effects(&inline.document, scopes, account_id) {
            Some(found) => {
                effects.allowed.extend(found.allowed);
                effects
                    .unconditional_denied
                    .extend(found.unconditional_denied);
            }
            None => unread.push(format!("inline policy {}{through}", inline.name)),
        }
    }
}

fn extract_s3_bucket_from_exact_arn(arn: &str) -> Option<&str> {
    let rest = arn.strip_prefix("arn:")?;
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some("s3"), Some(""), Some(""), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    if !partition.starts_with("aws") || resource.is_empty() || resource.contains('/') {
        return None;
    }
    Some(resource)
}

fn extract_s3_bucket_from_object_prefix(prefix: &str) -> Option<&str> {
    let rest = prefix.strip_prefix("arn:")?;
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some("s3"), Some(""), Some(""), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    let bucket = resource.strip_suffix('/')?;
    if !partition.starts_with("aws") || bucket.is_empty() || bucket.contains('/') {
        return None;
    }
    Some(bucket)
}

fn s3_target_for_pair(
    scopes: &[ProtectedScope<'_>],
    pair: ProtectedPair,
) -> Option<S3TargetAction> {
    let scope = scopes.get(pair.scope_idx)?;
    let action = *scope.actions.get(pair.action_idx)?;
    let resource = scope.resources.get(pair.resource_idx)?;
    match resource {
        ProtectedResourceArn::Exact(arn) => {
            let bucket = extract_s3_bucket_from_exact_arn(arn)?;
            let idx = S3_BUCKET_TAMPER_ACTIONS.iter().position(|&a| a == action)?;
            Some(S3TargetAction::Bucket {
                bucket: normalize_token(bucket),
                bit: 1u16 << idx,
            })
        }
        ProtectedResourceArn::Prefix(prefix) => {
            let bucket = extract_s3_bucket_from_object_prefix(prefix)?;
            let idx = S3_OBJECT_TAMPER_ACTIONS.iter().position(|&a| a == action)?;
            Some(S3TargetAction::Object {
                bucket: normalize_token(bucket),
                bit: 1u16 << idx,
            })
        }
    }
}

/// Strict IAM user or role ARN validator (`arn:aws*:iam::<12-digits>:(user|role)/<non-empty>`).
/// Rejects non-IAM ARNs such as `arn:aws:sts::...:assumed-role/...` and `:root` so bucket-policy
/// `ScopedS3Deny` exemptions fail closed when clearing IAM principals.
fn is_strict_iam_user_or_role_arn(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.contains(['*', '?']) || trimmed.contains("${") {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("arn:") else {
        return false;
    };
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some("iam"), Some(""), Some(arn_account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let partition_ok = partition.starts_with("aws")
        && partition
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let account_ok = arn_account.len() == 12 && arn_account.bytes().all(|b| b.is_ascii_digit());
    if !partition_ok || !account_ok {
        return false;
    }
    let path_and_name = if let Some(rest) = resource.strip_prefix("user/") {
        rest
    } else if let Some(rest) = resource.strip_prefix("role/") {
        rest
    } else {
        return false;
    };
    let name = path_and_name.rsplit('/').next().unwrap_or("");
    !name.is_empty()
}

/// Greedily covers 100% of `needed` using `candidates`, returning ONE deduplicated sorted union of
/// the `exempt_arns` from all relied-upon `ScopedS3Deny` statements, or `None` if `needed` cannot
/// be fully covered.
fn greedy_cover_exempt_union(
    needed: BucketS3DenyMask,
    candidates: &[&ScopedS3Deny],
) -> Option<Vec<String>> {
    if needed.is_empty() {
        return Some(Vec::new());
    }
    let total_coverage = candidates
        .iter()
        .fold(BucketS3DenyMask::default(), |acc, d| acc.union(d.denied));
    if !needed.subtract(total_coverage).is_empty() {
        return None;
    }

    let mut uncovered = needed;
    let mut union_exempt: BTreeSet<String> = BTreeSet::new();
    let mut used = vec![false; candidates.len()];

    while !uncovered.is_empty() {
        let best_idx = candidates
            .iter()
            .enumerate()
            .filter(|(idx, _)| !used[*idx])
            .filter_map(|(idx, deny)| {
                let gain = uncovered.intersect(deny.denied).bit_count();
                (gain > 0).then_some((idx, gain, deny.exempt_arns.len()))
            })
            .max_by(|a, b| {
                a.1.cmp(&b.1)
                    .then_with(|| b.2.cmp(&a.2))
                    .then_with(|| b.0.cmp(&a.0))
            })
            .map(|(idx, _, _)| idx)?;
        used[best_idx] = true;
        uncovered = uncovered.subtract(candidates[best_idx].denied);
        for arn in &candidates[best_idx].exempt_arns {
            union_exempt.insert(arn.clone());
        }
    }

    Some(union_exempt.into_iter().collect())
}

fn covering_scoped_s3_deny_exempt_union(
    remaining: BucketS3DenyMask,
    denies: &[ScopedS3Deny],
    account_id: &str,
    approved_admins: Option<&BTreeSet<String>>,
) -> Option<Vec<String>> {
    let intersecting: Vec<&ScopedS3Deny> = denies
        .iter()
        .filter(|d| !d.exempt_arns.is_empty() && !remaining.intersect(d.denied).is_empty())
        .collect();
    if intersecting.is_empty() {
        return None;
    }
    if let Some(approved) = approved_admins {
        let approved_only: Vec<&ScopedS3Deny> = intersecting
            .iter()
            .copied()
            .filter(|d| {
                d.exempt_arns
                    .iter()
                    .all(|arn| vault_principal_is_approved(arn, account_id, approved))
            })
            .collect();
        if let Some(union) = greedy_cover_exempt_union(remaining, &approved_only) {
            return Some(union);
        }
    }
    greedy_cover_exempt_union(remaining, &intersecting)
}

/// Attempts to clear a principal's remaining `effective_allowed` pairs via qualifying S3
/// bucket-policy `Deny` statements.
///
/// Returns `Some(exempt_arns)` when every remaining pair is an S3 pair covered by unconditional or
/// eligible `ScopedS3Deny` statements (with `exempt_arns` empty iff cleared purely
/// unconditionally), or `None` when any non-S3 or uncovered S3 pair remains.
fn clear_principal_with_s3_bucket_denies(
    effective_allowed: &BTreeSet<ProtectedPair>,
    scopes: &[ProtectedScope<'_>],
    s3_bucket_denies: &BTreeMap<String, BucketS3DenySummary>,
    account_id: &str,
    kind: &str,
    name_norm: &str,
    approved_set: Option<&BTreeSet<String>>,
) -> Option<BTreeSet<String>> {
    let mut needed_by_bucket: BTreeMap<String, BucketS3DenyMask> = BTreeMap::new();
    for &pair in effective_allowed {
        let target = s3_target_for_pair(scopes, pair)?;
        let (bucket, is_bucket_action, bit) = match target {
            S3TargetAction::Bucket { bucket, bit } => (bucket, true, bit),
            S3TargetAction::Object { bucket, bit } => (bucket, false, bit),
        };
        let unconditional = s3_bucket_denies
            .get(&bucket)
            .map(|d| d.unconditional_s3_denies)
            .unwrap_or_default();
        let covered_unconditionally = if is_bucket_action {
            (unconditional.bucket_actions & bit) != 0
        } else {
            (unconditional.object_actions & bit) != 0
        };
        if !covered_unconditionally {
            let entry = needed_by_bucket.entry(bucket).or_default();
            if is_bucket_action {
                entry.bucket_actions |= bit;
            } else {
                entry.object_actions |= bit;
            }
        }
    }

    if needed_by_bucket.is_empty() {
        return Some(BTreeSet::new());
    }

    let approved = approved_set?;
    let mut relied_exempt_arns: BTreeSet<String> = BTreeSet::new();

    for (bucket, needed_mask) in needed_by_bucket {
        let bucket_deny = s3_bucket_denies.get(&bucket)?;
        let eligible: Vec<&ScopedS3Deny> = bucket_deny
            .conditional_principal_s3_denies
            .iter()
            .filter(|deny| {
                !deny.exempt_arns.is_empty()
                    && deny
                        .exempt_arns
                        .iter()
                        .all(|arn| is_strict_iam_user_or_role_arn(arn))
                    && !deny.exempt_arns.iter().any(|arn| {
                        iam_arn_matches_principal(
                            &normalize_token(arn),
                            account_id,
                            kind,
                            name_norm,
                        )
                    })
                    && deny
                        .exempt_arns
                        .iter()
                        .all(|arn| vault_principal_is_approved(arn, account_id, approved))
            })
            .collect();
        let bucket_exempt = greedy_cover_exempt_union(needed_mask, &eligible)?;
        relied_exempt_arns.extend(bucket_exempt);
    }

    Some(relied_exempt_arns)
}

/// Evaluates every IAM user (including inherited group policies) and role in `authorizations`
/// against `scopes`, honoring unconditional IAM `Deny` statements and optional S3 bucket-policy
/// `Deny` summaries.
fn analyze_iam_log_tampering_with_denies(
    authorizations: &Authorizations,
    scopes: &[ProtectedScope<'_>],
    account_id: &str,
    s3_bucket_denies: Option<&BTreeMap<String, BucketS3DenySummary>>,
    approved_set: Option<&BTreeSet<String>>,
) -> IamLogGuardAnalysis {
    let mut holders_map: BTreeMap<RecordedIamLogHolder, String> = BTreeMap::new();
    let mut unread_set: BTreeSet<String> = BTreeSet::new();
    let mut synthetic_exempt_union: BTreeSet<String> = BTreeSet::new();

    for user in authorizations.users() {
        let name_norm = normalize_token(&user.name);
        let mut effects = PolicyEffectSummary::default();
        let mut principal_unread = Vec::new();
        inspect_principal_policies(
            authorizations,
            user,
            scopes,
            account_id,
            "",
            &mut effects,
            &mut principal_unread,
        );
        for group_name in &user.groups {
            match authorizations.group(group_name) {
                Some(group) => inspect_principal_policies(
                    authorizations,
                    group,
                    scopes,
                    account_id,
                    &format!(" (group {group_name})"),
                    &mut effects,
                    &mut principal_unread,
                ),
                None => principal_unread.push(format!("group {group_name}")),
            }
        }
        if name_norm.is_empty() {
            unread_set.insert("IAM user with empty name".to_owned());
        } else {
            for item in principal_unread {
                unread_set.insert(format!("user {}: {item}", user.name));
            }
            let effective_allowed: BTreeSet<ProtectedPair> = effects
                .allowed
                .difference(&effects.unconditional_denied)
                .copied()
                .collect();
            if !effective_allowed.is_empty() {
                let cleared = s3_bucket_denies.and_then(|denies| {
                    clear_principal_with_s3_bucket_denies(
                        &effective_allowed,
                        scopes,
                        denies,
                        account_id,
                        "user",
                        &name_norm,
                        approved_set,
                    )
                });
                match cleared {
                    Some(relied_exempt) => synthetic_exempt_union.extend(relied_exempt),
                    None => {
                        holders_map.insert(
                            RecordedIamLogHolder {
                                kind: "user".to_owned(),
                                name: name_norm,
                            },
                            format!("user {}", user.name.trim()),
                        );
                    }
                }
            }
        }
    }

    for role in authorizations.roles() {
        let name_norm = normalize_token(&role.name);
        let mut effects = PolicyEffectSummary::default();
        let mut principal_unread = Vec::new();
        inspect_principal_policies(
            authorizations,
            role,
            scopes,
            account_id,
            "",
            &mut effects,
            &mut principal_unread,
        );
        if name_norm.is_empty() {
            unread_set.insert("IAM role with empty name".to_owned());
        } else {
            for item in principal_unread {
                unread_set.insert(format!("role {}: {item}", role.name));
            }
            let effective_allowed: BTreeSet<ProtectedPair> = effects
                .allowed
                .difference(&effects.unconditional_denied)
                .copied()
                .collect();
            if !effective_allowed.is_empty() {
                let cleared = s3_bucket_denies.and_then(|denies| {
                    clear_principal_with_s3_bucket_denies(
                        &effective_allowed,
                        scopes,
                        denies,
                        account_id,
                        "role",
                        &name_norm,
                        approved_set,
                    )
                });
                match cleared {
                    Some(relied_exempt) => synthetic_exempt_union.extend(relied_exempt),
                    None => {
                        holders_map.insert(
                            RecordedIamLogHolder {
                                kind: "role".to_owned(),
                                name: name_norm,
                            },
                            format!("role {}", role.name.trim()),
                        );
                    }
                }
            }
        }
    }

    let synthetic_bucket_allows = if synthetic_exempt_union.is_empty() {
        Vec::new()
    } else {
        vec![RecordedVaultAllow {
            principals: vec![RecordedAllowPrincipal::Any],
            narrowing_arn_sets: vec![synthetic_exempt_union.into_iter().collect()],
            has_unjudged_condition: false,
        }]
    };

    IamLogGuardAnalysis {
        holders: holders_map.into_iter().collect(),
        unread_policies: unread_set.into_iter().collect(),
        synthetic_bucket_allows,
    }
}

/// Evaluates `authorizations` against `scopes` and builds the trimmable `iam-log-admin-guard`
/// [`Fact`] with `iam_holders` ordered unapproved-first for bounded portable export compaction.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_iam_log_admin_guard_fact(
    authorizations: &Result<Authorizations, CallError>,
    scopes: &[ProtectedScope<'_>],
    account_id: &str,
    s3_bucket_denies: Option<&BTreeMap<String, BucketS3DenySummary>>,
    approved_set: Option<&BTreeSet<String>>,
    permission_phrase: &str,
    observed_any: &mut bool,
    coverage: &mut Coverage,
) -> IamGuardOutcome {
    match authorizations {
        Err(error) => {
            *coverage = coverage.clone().and(*observed_any, error.reason());
            IamGuardOutcome {
                iam_read: false,
                any_iam_policy_unread: false,
                iam_holders: Vec::new(),
                synthetic_bucket_allows: Vec::new(),
                fact: fact(
                    "iam-log-admin-guard",
                    "IAM log administrator guard",
                    format!("{IAM_AUTH_CALL} {}.", error.describe()),
                    IAM_AUTH_CALL,
                ),
            }
        }
        Ok(authz) => {
            *observed_any = true;
            let analysis = analyze_iam_log_tampering_with_denies(
                authz,
                scopes,
                account_id,
                s3_bucket_denies,
                approved_set,
            );
            let unread = !analysis.unread_policies.is_empty();
            if unread {
                *coverage = coverage.clone().and(true, CallError::Unavailable.reason());
            }

            let mut sentences: Vec<Sentence> = Vec::new();
            let iam_holders: Vec<RecordedIamLogHolder> = match approved_set {
                None => {
                    for policy in &analysis.unread_policies {
                        sentences.push(Sentence {
                            weight: Weight::Unproven,
                            resource: None,
                            call: None,
                            text: format!("Unreadable IAM policy: {policy}."),
                        });
                    }
                    sentences.push(Sentence {
                        weight: Weight::Info,
                        resource: None,
                        call: None,
                        text: format!(
                            "Observed {} IAM principal(s) holding {permission_phrase}; awaiting approved_log_admin_principals setting.",
                            analysis.holders.len()
                        ),
                    });
                    analysis.holders.into_iter().map(|(h, _)| h).collect()
                }
                Some(approved) => {
                    let mut unapproved_holders: Vec<(RecordedIamLogHolder, String)> = Vec::new();
                    let mut approved_holders: Vec<(RecordedIamLogHolder, String)> = Vec::new();
                    for (holder, label) in analysis.holders {
                        if iam_principal_is_approved(
                            &holder.kind,
                            &holder.name,
                            account_id,
                            approved,
                        ) {
                            approved_holders.push((holder, label));
                        } else {
                            unapproved_holders.push((holder, label));
                        }
                    }

                    for (holder, label) in &unapproved_holders {
                        sentences.push(Sentence {
                            weight: Weight::Failure,
                            resource: Some(super::FailingResource::new(
                                format!("iam-{}/{}", holder.kind, holder.name),
                                label,
                            )),
                            call: None,
                            text: format!(
                                "Unapproved IAM principal {label} holds {permission_phrase}."
                            ),
                        });
                    }
                    for policy in &analysis.unread_policies {
                        sentences.push(Sentence {
                            weight: Weight::Unproven,
                            resource: None,
                            call: None,
                            text: format!(
                                "Unreadable IAM policy prevented full IAM verification: {policy}."
                            ),
                        });
                    }
                    let summary = if unapproved_holders.is_empty() {
                        format!(
                            "No IAM principal outside approved_log_admin_principals holds {permission_phrase}."
                        )
                    } else {
                        format!(
                            "Observed {} unapproved and {} approved IAM principal(s) holding {permission_phrase}.",
                            unapproved_holders.len(),
                            approved_holders.len()
                        )
                    };
                    sentences.push(Sentence {
                        weight: Weight::Info,
                        resource: None,
                        call: None,
                        text: summary,
                    });

                    unapproved_holders
                        .into_iter()
                        .chain(approved_holders)
                        .map(|(h, _)| h)
                        .collect()
                }
            };

            let detail = sentences
                .iter()
                .map(|sentence| sentence.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");

            IamGuardOutcome {
                iam_read: true,
                any_iam_policy_unread: unread,
                iam_holders,
                synthetic_bucket_allows: analysis.synthetic_bucket_allows,
                fact: Fact {
                    key: "iam-log-admin-guard".to_owned(),
                    label: "IAM log administrator guard".to_owned(),
                    detail,
                    source: IAM_AUTH_CALL.to_owned(),
                    sentences,
                },
            }
        }
    }
}

fn statement_s3_tamper_mask(
    obj: &Map<String, Value>,
    bucket_arn: &ProtectedResourceArn,
    object_prefix: &ProtectedResourceArn,
    effect: StatementEffect,
) -> Option<BucketS3DenyMask> {
    let has_action = obj.contains_key("Action");
    let has_not_action = obj.contains_key("NotAction");
    if has_action == has_not_action {
        return None;
    }
    let actions = json_string_list(obj.get("Action"))?;
    let not_actions = json_string_list(obj.get("NotAction"))?;
    if (has_action && actions.is_empty()) || (has_not_action && not_actions.is_empty()) {
        return None;
    }

    let has_resource = obj.contains_key("Resource");
    let has_not_resource = obj.contains_key("NotResource");
    if has_resource == has_not_resource {
        return None;
    }
    let resources = json_string_list(obj.get("Resource"))?;
    let not_resources = json_string_list(obj.get("NotResource"))?;
    if (has_resource && resources.is_empty()) || (has_not_resource && not_resources.is_empty()) {
        return None;
    }

    // Bucket-policy Deny statements must specify Resource directly (never NotResource) to qualify.
    if effect == StatementEffect::Deny && has_not_resource {
        return Some(BucketS3DenyMask::default());
    }

    let res_list = if has_resource {
        &resources
    } else {
        &not_resources
    };
    let bucket_actions =
        if target_matches_resource_patterns(bucket_arn, res_list, has_not_resource, effect, None) {
            action_indices_to_mask_u16(&statement_matching_action_indices(
                &actions,
                &not_actions,
                has_action,
                S3_BUCKET_TAMPER_ACTIONS,
            ))
        } else {
            0
        };
    let object_actions = if target_matches_resource_patterns(
        object_prefix,
        res_list,
        has_not_resource,
        effect,
        None,
    ) {
        action_indices_to_mask_u16(&statement_matching_action_indices(
            &actions,
            &not_actions,
            has_action,
            S3_OBJECT_TAMPER_ACTIONS,
        ))
    } else {
        0
    };

    Some(BucketS3DenyMask {
        bucket_actions,
        object_actions,
    })
}

/// Inspects an S3 bucket resource policy for `Allow` statements granting destructive or
/// protection-weakening actions (`s3:DeleteObject*`, `s3:BypassGovernanceRetention`,
/// `s3:PutBucketObjectLockConfiguration`, `s3:PutBucketVersioning`, `s3:PutBucketPolicy`, etc.) on
/// `bucket` (in `partition`), while honoring qualifying bucket-policy `Deny` statements.
///
/// Produces both compact [`RecordedVaultAllow`] entries for offline replay and human-readable
/// `unauthorized` / `unjudged` findings matching `cloudtrail_log_protection_outcome`. Returns
/// `None` if `document` is malformed IAM policy JSON.
pub(super) fn analyze_s3_bucket_policy_destructive_allows(
    document: &str,
    bucket: &str,
    partition: &str,
    account_id: &str,
    approved_admins: Option<&BTreeSet<String>>,
) -> Option<BucketPolicyGuardAnalysis> {
    let doc: Value = serde_json::from_str(document).ok()?;
    let statements = parse_policy_statements(&doc, false)?;

    let bucket_arn = ProtectedResourceArn::Exact(format!("arn:{partition}:s3:::{bucket}"));
    let object_prefix = ProtectedResourceArn::Prefix(format!("arn:{partition}:s3:::{bucket}/"));
    let mut analysis = BucketPolicyGuardAnalysis::default();
    let mut destructive_allows: Vec<(usize, &Map<String, Value>, BucketS3DenyMask)> = Vec::new();

    // Pass 1: validate every statement and collect qualifying S3 bucket-policy Deny masks.
    for (idx, obj) in statements.into_iter().enumerate() {
        let effect = parse_statement_effect(obj)?;
        let mask = statement_s3_tamper_mask(obj, &bucket_arn, &object_prefix, effect)?;
        match effect {
            StatementEffect::Deny => {
                let deny_kind = classify_negated_principal_arn_deny(obj, true)?;
                if !mask.is_empty() && deny_principal_is_wildcard(obj, false) {
                    match deny_kind {
                        NegatedPrincipalArnDeny::Unconditional => {
                            analysis.unconditional_s3_denies =
                                analysis.unconditional_s3_denies.union(mask);
                        }
                        NegatedPrincipalArnDeny::ExemptArns(exempt_arns) => {
                            analysis.conditional_principal_s3_denies.push(ScopedS3Deny {
                                exempt_arns,
                                denied: mask,
                            });
                        }
                        NegatedPrincipalArnDeny::NotQualified => {}
                    }
                }
            }
            StatementEffect::Allow => {
                if !mask.is_empty() {
                    destructive_allows.push((idx, obj, mask));
                }
            }
        }
    }

    // Pass 2: evaluate destructive Allow statements after subtracting unconditional denies and
    // narrowing via single-union ScopedS3Deny coverage.
    for (idx, obj, allow_mask) in destructive_allows {
        let remaining = allow_mask.subtract(analysis.unconditional_s3_denies);
        if remaining.is_empty() {
            continue;
        }

        let label = statement_label(obj, idx);
        let mut narrowing = parse_allow_principal_arn_condition(obj.get("Condition"))?;

        // Because `narrowing_arn_sets` is evaluated with OR (`.any()`), merge all relied-upon
        // `ScopedS3Deny` exempt sets covering `remaining` into ONE single sorted deduplicated union.
        if let Some(union_exempt) = covering_scoped_s3_deny_exempt_union(
            remaining,
            &analysis.conditional_principal_s3_denies,
            account_id,
            approved_admins,
        ) && !union_exempt.is_empty()
            && !narrowing.narrowing_arn_sets.contains(&union_exempt)
        {
            narrowing.narrowing_arn_sets.push(union_exempt);
        }

        let extracted = extract_allow_principals(obj)?;
        let recorded_allow = RecordedVaultAllow {
            principals: extracted.recorded,
            narrowing_arn_sets: narrowing.narrowing_arn_sets.clone(),
            has_unjudged_condition: narrowing.has_unjudged_condition,
        };

        if let Some(approved) = approved_admins {
            let mut unapproved_display = Vec::new();
            for (principal, display) in recorded_allow
                .principals
                .iter()
                .zip(extracted.display.iter())
            {
                if !allow_principal_is_approved(principal, account_id, approved) {
                    unapproved_display.push(display.clone());
                }
            }
            if !unapproved_display.is_empty()
                && !narrowing.is_narrowed_to_approved(account_id, approved)
            {
                if recorded_allow.has_unjudged_condition {
                    analysis.unjudged.push(format!(
                        "{label} grants log-deletion or bucket-protection modification to principal(s) ({}) under an unjudged aws:PrincipalArn condition ({})",
                        unapproved_display.join(", "),
                        narrowing.unjudged_reason.as_deref().unwrap_or("unknown")
                    ));
                } else {
                    analysis.unauthorized.push(format!(
                        "{label} grants log-deletion or bucket-protection modification to unapproved principal(s) ({})",
                        unapproved_display.join(", ")
                    ));
                }
            }
        }

        analysis.recorded_allows.push(recorded_allow);
    }

    Some(analysis)
}
