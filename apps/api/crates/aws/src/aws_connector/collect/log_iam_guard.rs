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

use super::{Fact, Sentence, Weight, fact, iam::Authorizations};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PatToken {
    Literal(char),
    AnyChar,
    AnySeq,
}

#[derive(Clone, Debug)]
struct CompiledPattern {
    tokens: Vec<PatToken>,
    has_unresolved_var: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatementEffect {
    Allow,
    Deny,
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

enum QualifiedBucketDeny {
    Unconditional,
    ScopedPrincipalArn(Vec<String>),
    NotQualified,
}

/// Returns the AWS partition for a Region name.
pub(super) fn aws_partition(region: &str) -> &'static str {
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

fn push_plain_wildcard_tokens(text: &str, tokens: &mut Vec<PatToken>) {
    for ch in text.chars() {
        match ch {
            '*' => tokens.push(PatToken::AnySeq),
            '?' => tokens.push(PatToken::AnyChar),
            other => tokens.push(PatToken::Literal(other)),
        }
    }
}

/// Splits an ARN pattern on its 5th colon (`arn:partition:service:region:account:resource_id`).
/// AWS IAM expands `${...}` policy variables only in the `resource_id` segment after the 5th `:`.
fn split_arn_resource_id(pattern: &str) -> (&str, Option<&str>) {
    let mut colons = 0usize;
    for (idx, ch) in pattern.char_indices() {
        if ch == ':' {
            colons += 1;
            if colons == 5 {
                return (&pattern[..=idx], Some(&pattern[idx + 1..]));
            }
        }
    }
    (pattern, None)
}

/// Tokenizes an IAM `Resource` / `NotResource` pattern, expanding supported `${...}` policy
/// variables in the post-5th-colon `resource_id` segment and flagging any unresolved variable.
fn compile_resource_pattern(
    pattern: &str,
    principal_account: Option<&str>,
    target_partition: Option<&str>,
) -> CompiledPattern {
    let mut tokens = Vec::new();
    let mut has_unresolved_var = false;
    let (prefix, resource_id) = split_arn_resource_id(pattern);
    push_plain_wildcard_tokens(prefix, &mut tokens);
    let Some(mut rest) = resource_id else {
        return CompiledPattern {
            tokens,
            has_unresolved_var,
        };
    };

    while !rest.is_empty() {
        if let Some(after_open) = rest.strip_prefix("${") {
            match after_open.find('}') {
                None => {
                    has_unresolved_var = true;
                    tokens.push(PatToken::AnySeq);
                    break;
                }
                Some(close_idx) => {
                    let inner = &after_open[..close_idx];
                    rest = &after_open[close_idx + 1..];
                    match inner {
                        "$" => tokens.push(PatToken::Literal('$')),
                        "*" => tokens.push(PatToken::Literal('*')),
                        "?" => tokens.push(PatToken::Literal('?')),
                        _ if inner.contains("${") => {
                            has_unresolved_var = true;
                            tokens.push(PatToken::AnySeq);
                        }
                        _ => {
                            let var_name = inner
                                .split_once(',')
                                .map_or(inner, |(name, _)| name)
                                .trim();
                            if var_name.eq_ignore_ascii_case("aws:principalaccount") {
                                if let Some(account) =
                                    principal_account.filter(|acct| !acct.is_empty())
                                {
                                    tokens.extend(account.chars().map(PatToken::Literal));
                                } else {
                                    has_unresolved_var = true;
                                    tokens.push(PatToken::AnySeq);
                                }
                            } else if var_name.eq_ignore_ascii_case("aws:partition") {
                                if let Some(partition) =
                                    target_partition.filter(|part| !part.is_empty())
                                {
                                    tokens.extend(partition.chars().map(PatToken::Literal));
                                } else {
                                    has_unresolved_var = true;
                                    tokens.push(PatToken::AnySeq);
                                }
                            } else {
                                has_unresolved_var = true;
                                tokens.push(PatToken::AnySeq);
                            }
                        }
                    }
                }
            }
        } else {
            let ch = rest.chars().next().expect("non-empty rest");
            rest = &rest[ch.len_utf8()..];
            match ch {
                '*' => tokens.push(PatToken::AnySeq),
                '?' => tokens.push(PatToken::AnyChar),
                other => tokens.push(PatToken::Literal(other)),
            }
        }
    }

    CompiledPattern {
        tokens,
        has_unresolved_var,
    }
}

fn tokens_match_exact(tokens: &[PatToken], text: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for &tok in tokens {
        let mut next = vec![false; t.len() + 1];
        match tok {
            PatToken::AnySeq => {
                let mut any = false;
                for j in 0..=t.len() {
                    any |= dp[j];
                    next[j] = any;
                }
            }
            PatToken::AnyChar => {
                for j in 0..t.len() {
                    if dp[j] {
                        next[j + 1] = true;
                    }
                }
            }
            PatToken::Literal(expected) => {
                for j in 0..t.len() {
                    if dp[j] && t[j] == expected {
                        next[j + 1] = true;
                    }
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
}

/// Returns `true` iff there exists at least one string starting with `prefix` that `tokens`
/// matches (e.g. `arn:aws:s3:::bucket/AWSLogs/*` overlaps prefix `arn:aws:s3:::bucket/`, while
/// `arn:aws:s3:::other-bucket/*` does not).
fn tokens_match_any_with_prefix(tokens: &[PatToken], prefix: &str) -> bool {
    let t: Vec<char> = prefix.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    if dp[t.len()] {
        return true;
    }
    for &tok in tokens {
        let mut next = vec![false; t.len() + 1];
        match tok {
            PatToken::AnySeq => {
                let mut any = false;
                for j in 0..=t.len() {
                    any |= dp[j];
                    next[j] = any;
                }
            }
            PatToken::AnyChar => {
                for j in 0..t.len() {
                    if dp[j] {
                        next[j + 1] = true;
                    }
                }
            }
            PatToken::Literal(expected) => {
                for j in 0..t.len() {
                    if dp[j] && t[j] == expected {
                        next[j + 1] = true;
                    }
                }
            }
        }
        dp = next;
        if dp[t.len()] {
            return true;
        }
    }
    false
}

/// Returns `true` when `tokens` matches `prefix + suffix` for every arbitrary `suffix`.
fn tokens_match_all_with_prefix(tokens: &[PatToken], prefix: &str) -> bool {
    if tokens.last() != Some(&PatToken::AnySeq) {
        return false;
    }
    let mut end = tokens.len();
    while end > 0 && tokens[end - 1] == PatToken::AnySeq {
        end -= 1;
    }
    let trimmed = &tokens[..end];
    prefix
        .char_indices()
        .map(|(i, _)| &prefix[..i])
        .chain(std::iter::once(prefix))
        .any(|head| tokens_match_exact(trimmed, head))
}

/// Case-insensitive wildcard matcher for AWS IAM actions (`*` and `?`).
fn wildcard_match_action(pattern: &str, action: &str) -> bool {
    let mut tokens = Vec::new();
    push_plain_wildcard_tokens(&pattern.trim().to_ascii_lowercase(), &mut tokens);
    tokens_match_exact(&tokens, &action.trim().to_ascii_lowercase())
}

#[cfg(test)]
fn wildcard_matches_any_with_prefix(pattern: &str, prefix: &str) -> bool {
    let mut tokens = Vec::new();
    push_plain_wildcard_tokens(pattern, &mut tokens);
    tokens_match_any_with_prefix(&tokens, prefix)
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

fn non_aws_principal_is_approved(raw: &str, approved: &BTreeSet<String>) -> bool {
    let norm = normalize_token(raw);
    !norm.is_empty()
        && norm != "*"
        && !norm.contains(['*', '?'])
        && !norm.contains("${")
        && approved.contains(&norm)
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

fn statement_matching_action_indices(
    actions: &[String],
    not_actions: &[String],
    has_action: bool,
    targets: &[&str],
) -> Vec<usize> {
    targets
        .iter()
        .enumerate()
        .filter_map(|(idx, target)| {
            let matched = if has_action {
                actions.iter().any(|pat| wildcard_match_action(pat, target))
            } else {
                !not_actions
                    .iter()
                    .any(|pat| wildcard_match_action(pat, target))
            };
            matched.then_some(idx)
        })
        .collect()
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
    let statements = match doc.get("Statement")? {
        Value::Array(arr) => arr.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let principal_account = (!account_id.is_empty()).then_some(account_id);
    let mut summary = PolicyEffectSummary::default();
    for stmt in statements {
        let obj = stmt.as_object()?;
        let effect = match obj.get("Effect").and_then(Value::as_str)? {
            "Allow" => StatementEffect::Allow,
            "Deny" => StatementEffect::Deny,
            _ => return None,
        };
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

#[cfg(test)]
pub(super) fn iam_policy_grants_any(
    document: &str,
    scopes: &[ProtectedScope<'_>],
    account_id: &str,
) -> Option<bool> {
    let summary = iam_policy_effects(document, scopes, account_id)?;
    Some(
        summary
            .allowed
            .difference(&summary.unconditional_denied)
            .next()
            .is_some(),
    )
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

#[cfg(test)]
pub(super) fn analyze_iam_log_tampering(
    authorizations: &Authorizations,
    scopes: &[ProtectedScope<'_>],
    account_id: &str,
) -> IamLogGuardAnalysis {
    analyze_iam_log_tampering_with_denies(authorizations, scopes, account_id, None, None)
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
                            call: None,
                            text: format!("Unreadable IAM policy: {policy}."),
                        });
                    }
                    sentences.push(Sentence {
                        weight: Weight::Info,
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

                    for (_, label) in &unapproved_holders {
                        sentences.push(Sentence {
                            weight: Weight::Failure,
                            call: None,
                            text: format!(
                                "Unapproved IAM principal {label} holds {permission_phrase}."
                            ),
                        });
                    }
                    for policy in &analysis.unread_policies {
                        sentences.push(Sentence {
                            weight: Weight::Unproven,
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

fn deny_principal_is_wildcard(obj: &Map<String, Value>) -> bool {
    if obj.contains_key("NotPrincipal") {
        return false;
    }
    match obj.get("Principal") {
        Some(Value::String(s)) => s == "*",
        Some(Value::Object(kinds)) if kinds.len() == 1 => match kinds.get("AWS") {
            Some(Value::String(s)) => s == "*",
            Some(Value::Array(items)) => items.len() == 1 && items[0].as_str() == Some("*"),
            _ => false,
        },
        _ => false,
    }
}

fn classify_bucket_deny_condition(obj: &Map<String, Value>) -> Option<QualifiedBucketDeny> {
    let Some(cond_val) = obj.get("Condition") else {
        return Some(QualifiedBucketDeny::Unconditional);
    };
    let cond_map = cond_val.as_object()?;
    if cond_map.is_empty() {
        return Some(QualifiedBucketDeny::Unconditional);
    }

    let mut exempt_set: BTreeSet<String> = BTreeSet::new();
    for (op, keys_val) in cond_map {
        let keys_map = keys_val.as_object()?;
        if !matches!(
            op.as_str(),
            "ArnNotEquals" | "ArnNotLike" | "StringNotEquals" | "StringNotLike"
        ) || keys_map.is_empty()
        {
            return Some(QualifiedBucketDeny::NotQualified);
        }
        for (key, raw_vals) in keys_map {
            if !key.eq_ignore_ascii_case("aws:principalarn") {
                return Some(QualifiedBucketDeny::NotQualified);
            }
            let Some(vals) = json_string_list(Some(raw_vals)) else {
                return Some(QualifiedBucketDeny::NotQualified);
            };
            if vals.is_empty() {
                return Some(QualifiedBucketDeny::NotQualified);
            }
            for raw in vals {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.contains(['*', '?'])
                    || trimmed.contains("${")
                    || !trimmed.starts_with("arn:")
                {
                    return Some(QualifiedBucketDeny::NotQualified);
                }
                exempt_set.insert(trimmed.to_owned());
            }
        }
    }

    if exempt_set.is_empty() {
        Some(QualifiedBucketDeny::NotQualified)
    } else {
        Some(QualifiedBucketDeny::ScopedPrincipalArn(
            exempt_set.into_iter().collect(),
        ))
    }
}

fn action_indices_to_mask(indices: &[usize]) -> u16 {
    let mut mask = 0u16;
    for &idx in indices {
        if idx < 16 {
            mask |= 1u16 << idx;
        }
    }
    mask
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
    let bucket_actions = if target_matches_resource_patterns(
        bucket_arn,
        res_list,
        has_not_resource,
        effect,
        None,
    ) {
        action_indices_to_mask(&statement_matching_action_indices(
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
        action_indices_to_mask(&statement_matching_action_indices(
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
    let statements = match doc.get("Statement")? {
        Value::Array(arr) if !arr.is_empty() => arr.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };

    let bucket_arn = ProtectedResourceArn::Exact(format!("arn:{partition}:s3:::{bucket}"));
    let object_prefix = ProtectedResourceArn::Prefix(format!("arn:{partition}:s3:::{bucket}/"));
    let mut analysis = BucketPolicyGuardAnalysis::default();
    let mut destructive_allows: Vec<(usize, &Map<String, Value>, BucketS3DenyMask)> = Vec::new();

    // Pass 1: validate every statement and collect qualifying S3 bucket-policy Deny masks.
    for (idx, stmt) in statements.into_iter().enumerate() {
        let obj = stmt.as_object()?;
        let effect = match obj.get("Effect").and_then(Value::as_str)? {
            "Allow" => StatementEffect::Allow,
            "Deny" => StatementEffect::Deny,
            _ => return None,
        };
        let mask = statement_s3_tamper_mask(obj, &bucket_arn, &object_prefix, effect)?;
        match effect {
            StatementEffect::Deny => {
                let deny_kind = classify_bucket_deny_condition(obj)?;
                if !mask.is_empty() && deny_principal_is_wildcard(obj) {
                    match deny_kind {
                        QualifiedBucketDeny::Unconditional => {
                            analysis.unconditional_s3_denies =
                                analysis.unconditional_s3_denies.union(mask);
                        }
                        QualifiedBucketDeny::ScopedPrincipalArn(exempt_arns) => {
                            analysis
                                .conditional_principal_s3_denies
                                .push(ScopedS3Deny {
                                    exempt_arns,
                                    denied: mask,
                                });
                        }
                        QualifiedBucketDeny::NotQualified => {}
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

        let label = match obj.get("Sid").and_then(Value::as_str) {
            Some(sid) if !sid.is_empty() => format!("statement {} ({sid})", idx + 1),
            _ => format!("statement {}", idx + 1),
        };

        let mut narrowing_arn_sets: Vec<Vec<String>> = Vec::new();
        let mut has_unjudged_condition = false;
        let mut unjudged_reason: Option<String> = None;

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
                            has_unjudged_condition = true;
                            unjudged_reason.get_or_insert_with(|| format!("{op} on {key}"));
                        } else {
                            narrowing_arn_sets.push(vals);
                        }
                    } else if !negated_or_if_exists {
                        has_unjudged_condition = true;
                        unjudged_reason.get_or_insert_with(|| format!("{op} on {key}"));
                    }
                }
            }
        }

        // Because `narrowing_arn_sets` is evaluated with OR (`.any()`), merge all relied-upon
        // `ScopedS3Deny` exempt sets covering `remaining` into ONE single sorted deduplicated union.
        if let Some(union_exempt) = covering_scoped_s3_deny_exempt_union(
            remaining,
            &analysis.conditional_principal_s3_denies,
            account_id,
            approved_admins,
        ) && !union_exempt.is_empty()
            && !narrowing_arn_sets.contains(&union_exempt)
        {
            narrowing_arn_sets.push(union_exempt);
        }

        let (principals, display_principals) = match (obj.get("Principal"), obj.get("NotPrincipal"))
        {
            (None, Some(_)) => (
                vec![RecordedAllowPrincipal::Any],
                vec!["NotPrincipal".to_owned()],
            ),
            (Some(principal_val), None) => match principal_val {
                Value::String(s) if s == "*" => {
                    (vec![RecordedAllowPrincipal::Any], vec!["*".to_owned()])
                }
                Value::Object(kinds) if !kinds.is_empty() => {
                    let mut recorded = Vec::new();
                    let mut display = Vec::new();
                    for (kind, raw) in kinds {
                        let names = json_string_list(Some(raw))?;
                        if names.is_empty() {
                            return None;
                        }
                        for name in names {
                            display.push(format!("{kind}:{name}"));
                            if kind == "AWS" {
                                recorded.push(RecordedAllowPrincipal::Aws { value: name });
                            } else {
                                recorded.push(RecordedAllowPrincipal::Other { value: name });
                            }
                        }
                    }
                    (recorded, display)
                }
                _ => return None,
            },
            _ => return None,
        };

        let recorded_allow = RecordedVaultAllow {
            principals,
            narrowing_arn_sets,
            has_unjudged_condition,
        };

        if let Some(approved) = approved_admins {
            let mut unapproved_display = Vec::new();
            for (principal, display) in recorded_allow
                .principals
                .iter()
                .zip(display_principals.iter())
            {
                let is_approved = match principal {
                    RecordedAllowPrincipal::Any => false,
                    RecordedAllowPrincipal::Aws { value } => {
                        vault_principal_is_approved(value, account_id, approved)
                    }
                    RecordedAllowPrincipal::Other { value } => {
                        non_aws_principal_is_approved(value, approved)
                    }
                };
                if !is_approved {
                    unapproved_display.push(display.clone());
                }
            }
            if !unapproved_display.is_empty() {
                let narrowed_to_approved = recorded_allow.narrowing_arn_sets.iter().any(|set| {
                    !set.is_empty()
                        && set
                            .iter()
                            .all(|arn| vault_principal_is_approved(arn, account_id, approved))
                });
                if !narrowed_to_approved {
                    if recorded_allow.has_unjudged_condition {
                        analysis.unjudged.push(format!(
                            "{label} grants log-deletion or bucket-protection modification to principal(s) ({}) under an unjudged aws:PrincipalArn condition ({})",
                            unapproved_display.join(", "),
                            unjudged_reason.as_deref().unwrap_or("unknown")
                        ));
                    } else {
                        analysis.unauthorized.push(format!(
                            "{label} grants log-deletion or bucket-protection modification to unapproved principal(s) ({})",
                            unapproved_display.join(", ")
                        ));
                    }
                }
            }
        }

        analysis.recorded_allows.push(recorded_allow);
    }

    Some(analysis)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{
        CLOUDTRAIL_TAMPER_ACTIONS, CLOUDWATCH_LOGS_TAMPER_ACTIONS, ProtectedResourceArn,
        ProtectedScope, S3_BUCKET_TAMPER_ACTIONS, S3_OBJECT_TAMPER_ACTIONS,
        analyze_iam_log_tampering, analyze_s3_bucket_policy_destructive_allows,
        build_iam_log_admin_guard_fact, iam_policy_grants_any, wildcard_matches_any_with_prefix,
    };
    use crate::{
        aws_connector::{
            collect::{Weight, iam::Authorizations},
            essential_eight_settings::{
                CloudTrailLogProtectionInputs, EssentialEightSettings, RecordedAllowPrincipal,
                RecordedIamLogHolder, RecordedVaultAllow, cloudtrail_log_protection_outcome,
            },
            source::{Authorization, InlinePolicy, ManagedPolicy, Principal},
        },
        connector_contract::{Coverage, Outcome},
    };

    const ACCOUNT: &str = "111122223333";

    #[test]
    fn prefix_wildcard_intersection_distinguishes_in_scope_and_sibling_buckets() {
        let prefix = "arn:aws:s3:::audit-logs/";
        assert!(wildcard_matches_any_with_prefix("*", prefix));
        assert!(wildcard_matches_any_with_prefix("arn:aws:s3:::*", prefix));
        assert!(wildcard_matches_any_with_prefix(
            "arn:aws:s3:::audit-logs/*",
            prefix
        ));
        assert!(wildcard_matches_any_with_prefix(
            "arn:aws:s3:::audit-logs/AWSLogs/111122223333/*",
            prefix
        ));
        assert!(wildcard_matches_any_with_prefix(
            "arn:aws:s3:::audit-*/AWSLogs/*",
            prefix
        ));
        assert!(!wildcard_matches_any_with_prefix(
            "arn:aws:s3:::audit-logs",
            prefix
        ));
        assert!(!wildcard_matches_any_with_prefix(
            "arn:aws:s3:::audit-logs-dev/*",
            prefix
        ));
        assert!(!wildcard_matches_any_with_prefix(
            "arn:aws:s3:::unrelated/*",
            prefix
        ));
    }

    #[test]
    fn put_bucket_object_lock_configuration_is_guarded_and_non_existent_action_removed() {
        assert!(S3_BUCKET_TAMPER_ACTIONS.contains(&"s3:putbucketobjectlockconfiguration"));
        assert!(!S3_BUCKET_TAMPER_ACTIONS.contains(&"s3:putobjectlockconfiguration"));
        assert!(!S3_BUCKET_TAMPER_ACTIONS.contains(&"s3:deletebucketpublicaccessblock"));

        let scopes = vec![ProtectedScope {
            actions: S3_BUCKET_TAMPER_ACTIONS,
            resources: vec![ProtectedResourceArn::Exact(
                "arn:aws:s3:::org-audit-bucket".to_owned(),
            )],
        }];
        let lock_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutBucketObjectLockConfiguration","Resource":"arn:aws:s3:::org-audit-bucket"}]}"#;
        assert_eq!(iam_policy_grants_any(lock_policy, &scopes, ACCOUNT), Some(true));
    }

    #[test]
    fn iam_policy_resource_scoping_avoids_false_positives_and_catches_not_action_and_not_resource()
    {
        let scopes = vec![
            ProtectedScope {
                actions: CLOUDTRAIL_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Exact(
                    "arn:aws:cloudtrail:us-east-1:111122223333:trail/org-audit".to_owned(),
                )],
            },
            ProtectedScope {
                actions: S3_BUCKET_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Exact(
                    "arn:aws:s3:::org-audit-bucket".to_owned(),
                )],
            },
            ProtectedScope {
                actions: S3_OBJECT_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Prefix(
                    "arn:aws:s3:::org-audit-bucket/".to_owned(),
                )],
            },
        ];

        // Delete on unrelated bucket must not trigger.
        let unrelated = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::scratch-bucket/*"}]}"#;
        assert_eq!(iam_policy_grants_any(unrelated, &scopes, ACCOUNT), Some(false));

        // Delete on CloudTrail bucket sub-prefix must trigger.
        let sub_prefix = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject*","Resource":"arn:aws:s3:::org-audit-bucket/AWSLogs/*"}]}"#;
        assert_eq!(iam_policy_grants_any(sub_prefix, &scopes, ACCOUNT), Some(true));

        // NotAction excluding only s3:GetObject still grants cloudtrail:StopLogging.
        let not_action = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":"s3:GetObject","Resource":"*"}]}"#;
        assert_eq!(iam_policy_grants_any(not_action, &scopes, ACCOUNT), Some(true));

        // NotResource excluding only a single file inside the bucket still allows deleting other objects.
        let partial_not_resource = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","NotResource":"arn:aws:s3:::org-audit-bucket/keep.txt"}]}"#;
        assert_eq!(
            iam_policy_grants_any(partial_not_resource, &scopes, ACCOUNT),
            Some(true)
        );

        // NotResource excluding the entire bucket object prefix does not grant object delete on the bucket.
        let full_not_resource = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","NotResource":"arn:aws:s3:::org-audit-bucket/*"}]}"#;
        assert_eq!(
            iam_policy_grants_any(full_not_resource, &scopes, ACCOUNT),
            Some(false)
        );

        // Malformed JSON or missing Resource returns None (unread).
        assert_eq!(iam_policy_grants_any("{not-json", &scopes, ACCOUNT), None);
        let no_resource = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cloudtrail:StopLogging"}]}"#;
        assert_eq!(iam_policy_grants_any(no_resource, &scopes, ACCOUNT), None);
    }

    #[test]
    fn policy_variables_in_resource_and_not_resource_are_handled_conservatively() {
        let scopes = vec![
            ProtectedScope {
                actions: CLOUDTRAIL_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Exact(
                    "arn:aws:cloudtrail:us-east-1:111122223333:trail/org-audit".to_owned(),
                )],
            },
            ProtectedScope {
                actions: S3_BUCKET_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Exact(
                    "arn:aws:s3:::111122223333-audit-aws".to_owned(),
                )],
            },
            ProtectedScope {
                actions: S3_OBJECT_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Prefix(
                    "arn:aws:s3:::111122223333-audit-aws/".to_owned(),
                )],
            },
        ];

        // Known variables `${aws:PrincipalAccount}` and `${aws:Partition}` (case-insensitive)
        // resolve cleanly in Allow + Resource.
        let known_vars = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutBucketPolicy","Resource":"arn:aws:s3:::${AWS:PRINCIPALACCOUNT}-audit-${aws:Partition}"}]}"#;
        assert_eq!(
            iam_policy_grants_any(known_vars, &scopes, ACCOUNT),
            Some(true)
        );

        // `${aws:PrincipalAccount}` targeting a different account's bucket does not match.
        let other_account = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutBucketPolicy","Resource":"arn:aws:s3:::${aws:PrincipalAccount}-other-bucket"}]}"#;
        assert_eq!(
            iam_policy_grants_any(other_account, &scopes, ACCOUNT),
            Some(false)
        );

        // Unresolvable `${aws:PrincipalTag/team}`, `${aws:username}`, default values, and unclosed
        // `${` match conservatively in Allow + Resource.
        for resource in [
            "arn:aws:cloudtrail:us-east-1:111122223333:trail/${aws:PrincipalTag/team}",
            "arn:aws:cloudtrail:us-east-1:111122223333:trail/${aws:username}",
            "arn:aws:cloudtrail:us-east-1:111122223333:trail/${aws:PrincipalTag/env, 'prod'}",
            "arn:aws:cloudtrail:us-east-1:111122223333:trail/${unclosed",
        ] {
            let doc = format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"cloudtrail:StopLogging","Resource":"{resource}"}}]}}"#
            );
            assert_eq!(
                iam_policy_grants_any(&doc, &scopes, ACCOUNT),
                Some(true),
                "unresolved variable resource {resource} must conservatively match Allow"
            );
        }

        // Special escapes `${*}`, `${?}`, `${$}` match literally rather than as wildcards.
        let literal_star = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cloudtrail:StopLogging","Resource":"arn:aws:cloudtrail:us-east-1:111122223333:trail/org-${*}"}]}"#;
        assert_eq!(
            iam_policy_grants_any(literal_star, &scopes, ACCOUNT),
            Some(false)
        );
        let literal_dollar_scope = vec![ProtectedScope {
            actions: CLOUDTRAIL_TAMPER_ACTIONS,
            resources: vec![ProtectedResourceArn::Exact(
                "arn:aws:cloudtrail:us-east-1:111122223333:trail/org-$*?a".to_owned(),
            )],
        }];
        let literal_escapes = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cloudtrail:StopLogging","Resource":"arn:aws:cloudtrail:us-east-1:111122223333:trail/org-${$}${*}${?}a"}]}"#;
        assert_eq!(
            iam_policy_grants_any(literal_escapes, &literal_dollar_scope, ACCOUNT),
            Some(true)
        );

        // Allow + NotResource with unresolved variable cannot prove exclusion -> stays in scope.
        let unresolved_not_res = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cloudtrail:StopLogging","NotResource":"arn:aws:cloudtrail:us-east-1:111122223333:trail/${aws:PrincipalTag/team}"}]}"#;
        assert_eq!(
            iam_policy_grants_any(unresolved_not_res, &scopes, ACCOUNT),
            Some(true)
        );

        // Allow + NotResource with known variables cleanly excludes the protected bucket objects.
        let resolved_not_res = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","NotResource":"arn:aws:s3:::${aws:PrincipalAccount}-audit-${aws:Partition}/*"}]}"#;
        assert_eq!(
            iam_policy_grants_any(resolved_not_res, &scopes, ACCOUNT),
            Some(false)
        );

        // Deny + Resource with unresolved variable must NOT clear Allow (fail-closed).
        let unresolved_deny = r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"cloudtrail:StopLogging","Resource":"*"},
            {"Effect":"Deny","Action":"cloudtrail:StopLogging","Resource":"arn:aws:cloudtrail:us-east-1:111122223333:trail/${aws:PrincipalTag/team}"}
        ]}"#;
        assert_eq!(
            iam_policy_grants_any(unresolved_deny, &scopes, ACCOUNT),
            Some(true)
        );

        // Deny + Resource with known variables covering full prefix clears Allow cleanly.
        let resolved_deny = r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:DeleteObject","Resource":"*"},
            {"Effect":"Deny","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::${aws:PrincipalAccount}-audit-${aws:Partition}/*"}
        ]}"#;
        assert_eq!(
            iam_policy_grants_any(resolved_deny, &scopes, ACCOUNT),
            Some(false)
        );

        // Deny + NotResource with unresolved variable or overlapping prefix must NOT clear Allow.
        let unresolved_deny_not_res = r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:DeleteObject","Resource":"*"},
            {"Effect":"Deny","Action":"s3:DeleteObject","NotResource":"arn:aws:s3:::unrelated/${aws:username}/*"}
        ]}"#;
        assert_eq!(
            iam_policy_grants_any(unresolved_deny_not_res, &scopes, ACCOUNT),
            Some(true)
        );
        let overlapping_deny_not_res = r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:DeleteObject","Resource":"*"},
            {"Effect":"Deny","Action":"s3:DeleteObject","NotResource":"arn:aws:s3:::111122223333-audit-aws/keep.txt"}
        ]}"#;
        assert_eq!(
            iam_policy_grants_any(overlapping_deny_not_res, &scopes, ACCOUNT),
            Some(true)
        );

        // Deny + NotResource on strictly unrelated bucket cleanly denies protected bucket.
        let clean_deny_not_res = r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:DeleteObject","Resource":"*"},
            {"Effect":"Deny","Action":"s3:DeleteObject","NotResource":"arn:aws:s3:::scratch-only/*"}
        ]}"#;
        assert_eq!(
            iam_policy_grants_any(clean_deny_not_res, &scopes, ACCOUNT),
            Some(false)
        );
    }

    #[test]
    fn unconditional_iam_deny_clears_allow_but_conditional_iam_deny_does_not() {
        let scopes = vec![
            ProtectedScope {
                actions: CLOUDTRAIL_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Exact(
                    "arn:aws:cloudtrail:us-east-1:111122223333:trail/org-audit".to_owned(),
                )],
            },
            ProtectedScope {
                actions: S3_OBJECT_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Prefix(
                    "arn:aws:s3:::org-audit-bucket/".to_owned(),
                )],
            },
        ];

        // Conditional Deny must NEVER clear an Allow.
        let conditional_deny = r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::org-audit-bucket/*"},
            {"Effect":"Deny","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::org-audit-bucket/*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"false"}}}
        ]}"#;
        assert_eq!(
            iam_policy_grants_any(conditional_deny, &scopes, ACCOUNT),
            Some(true)
        );

        // Empty Condition `{}` on Deny is unconditional and clears matching Allow.
        let empty_cond_deny = r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::org-audit-bucket/*"},
            {"Effect":"Deny","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::org-audit-bucket/*","Condition":{}}
        ]}"#;
        assert_eq!(
            iam_policy_grants_any(empty_cond_deny, &scopes, ACCOUNT),
            Some(false)
        );

        // AdministratorAccess + unconditional Deny covering every scope clears the principal,
        // whereas missing even one action (e.g. cloudtrail:*) leaves them as a holder.
        let authz = Authorizations::new(vec![
            Authorization::Role(Principal {
                name: "fully-denied-admin".to_owned(),
                attached: vec!["arn:aws:iam::aws:policy/AdministratorAccess".to_owned()],
                inline: vec![InlinePolicy {
                    name: "deny-log-tamper".to_owned(),
                    document: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["cloudtrail:*","s3:*"],"Resource":["arn:aws:cloudtrail:us-east-1:111122223333:trail/org-audit","arn:aws:s3:::org-audit-bucket/*"]}]}"#.to_owned(),
                }],
                groups: Vec::new(),
            }),
            Authorization::Role(Principal {
                name: "partially-denied-admin".to_owned(),
                attached: vec!["arn:aws:iam::aws:policy/AdministratorAccess".to_owned()],
                inline: vec![InlinePolicy {
                    name: "deny-s3-only".to_owned(),
                    document: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::org-audit-bucket/*"}]}"#.to_owned(),
                }],
                groups: Vec::new(),
            }),
        ]);
        let res = analyze_iam_log_tampering(&authz, &scopes, ACCOUNT);
        assert_eq!(
            res.holders,
            vec![(
                RecordedIamLogHolder {
                    kind: "role".to_owned(),
                    name: "partially-denied-admin".to_owned(),
                },
                "role partially-denied-admin".to_owned(),
            )]
        );
    }

    #[test]
    fn analyze_iam_log_tampering_inherits_groups_and_flags_unread_policies() {
        let authz = Authorizations::new(vec![
            Authorization::User(Principal {
                name: "Alice".to_owned(),
                attached: Vec::new(),
                inline: Vec::new(),
                groups: vec!["log-ops".to_owned()],
            }),
            Authorization::Group(Principal {
                name: "log-ops".to_owned(),
                attached: vec!["arn:aws:iam::111122223333:policy/cw-delete".to_owned()],
                inline: Vec::new(),
                groups: Vec::new(),
            }),
            Authorization::Role(Principal {
                name: "broken-role".to_owned(),
                attached: Vec::new(),
                inline: vec![InlinePolicy {
                    name: "corrupt".to_owned(),
                    document: "{invalid".to_owned(),
                }],
                groups: Vec::new(),
            }),
            Authorization::Policy(ManagedPolicy {
                arn: "arn:aws:iam::111122223333:policy/cw-delete".to_owned(),
                name: "cw-delete".to_owned(),
                attachment_count: Some(1),
                document: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:PutLogGroupDeletionProtection","Resource":"arn:aws:logs:us-east-1:111122223333:log-group:/aws/cloudtrail/audit:*"}]}"#
                        .to_owned(),
                ),
            }),
        ]);

        let scopes = vec![ProtectedScope {
            actions: CLOUDWATCH_LOGS_TAMPER_ACTIONS,
            resources: vec![
                ProtectedResourceArn::Exact(
                    "arn:aws:logs:us-east-1:111122223333:log-group:/aws/cloudtrail/audit"
                        .to_owned(),
                ),
                ProtectedResourceArn::Prefix(
                    "arn:aws:logs:us-east-1:111122223333:log-group:/aws/cloudtrail/audit:"
                        .to_owned(),
                ),
            ],
        }];

        let result = analyze_iam_log_tampering(&authz, &scopes, ACCOUNT);
        assert_eq!(
            result.holders,
            vec![(
                RecordedIamLogHolder {
                    kind: "user".to_owned(),
                    name: "alice".to_owned(),
                },
                "user Alice".to_owned(),
            )]
        );
        assert_eq!(
            result.unread_policies,
            vec!["role broken-role: inline policy corrupt".to_owned()]
        );
    }

    #[test]
    fn bucket_policy_guard_allows_cloudtrail_delivery_and_flags_destructive_allows() {
        let approved: BTreeSet<String> = [format!("arn:aws:iam::{ACCOUNT}:user/priya")]
            .into_iter()
            .collect();

        // Standard CloudTrail delivery policy (GetBucketAcl + PutObject) is not destructive.
        let delivery_policy = r#"{
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AWSCloudTrailAclCheck",
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                    "Action": "s3:GetBucketAcl",
                    "Resource": "arn:aws:s3:::northwind-cloudtrail-logs"
                },
                {
                    "Sid": "AWSCloudTrailWrite",
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                    "Action": "s3:PutObject",
                    "Resource": "arn:aws:s3:::northwind-cloudtrail-logs/AWSLogs/111122223333/*",
                    "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}
                }
            ]
        }"#;
        let delivery = analyze_s3_bucket_policy_destructive_allows(
            delivery_policy,
            "northwind-cloudtrail-logs",
            "aws",
            ACCOUNT,
            Some(&approved),
        )
        .expect("valid delivery policy");
        assert!(delivery.recorded_allows.is_empty());
        assert!(delivery.unauthorized.is_empty());
        assert!(delivery.unjudged.is_empty());

        // Statement granting s3:DeleteObject* to unapproved role fails.
        let delete_policy = r#"{
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "AllowDevDelete",
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::111122223333:role/deploy"},
                "Action": "s3:DeleteObject*",
                "Resource": "arn:aws:s3:::northwind-cloudtrail-logs/*"
            }]
        }"#;
        let del = analyze_s3_bucket_policy_destructive_allows(
            delete_policy,
            "northwind-cloudtrail-logs",
            "aws",
            ACCOUNT,
            Some(&approved),
        )
        .expect("valid delete policy");
        assert_eq!(del.recorded_allows.len(), 1);
        assert_eq!(del.unauthorized.len(), 1);
        assert!(del.unjudged.is_empty());

        // Statement narrowed via ArnEquals aws:PrincipalArn to approved admin passes.
        let narrowed_policy = format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [{{
                    "Sid": "AdminRetention",
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:PutBucketObjectLockConfiguration",
                    "Resource": "arn:aws:s3:::northwind-cloudtrail-logs",
                    "Condition": {{"ArnEquals": {{"aws:PrincipalArn": "arn:aws:iam::{ACCOUNT}:user/priya"}}}}
                }}]
            }}"#
        );
        let narrowed = analyze_s3_bucket_policy_destructive_allows(
            &narrowed_policy,
            "northwind-cloudtrail-logs",
            "aws",
            ACCOUNT,
            Some(&approved),
        )
        .expect("valid narrowed policy");
        assert_eq!(narrowed.recorded_allows.len(), 1);
        assert!(narrowed.unauthorized.is_empty());
        assert!(narrowed.unjudged.is_empty());

        // Wildcard aws:PrincipalArn condition cannot be proven -> unjudged.
        let wildcard_cond = format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [{{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:DeleteObject",
                    "Resource": "arn:aws:s3:::northwind-cloudtrail-logs/*",
                    "Condition": {{"ArnLike": {{"aws:PrincipalArn": "arn:aws:iam::{ACCOUNT}:role/log-*"}}}}
                }}]
            }}"#
        );
        let unjudged = analyze_s3_bucket_policy_destructive_allows(
            &wildcard_cond,
            "northwind-cloudtrail-logs",
            "aws",
            ACCOUNT,
            Some(&approved),
        )
        .expect("valid wildcard policy");
        assert!(unjudged.unauthorized.is_empty());
        assert_eq!(unjudged.unjudged.len(), 1);
    }

    #[test]
    fn s3_bucket_policy_unconditional_and_multi_scoped_denies_preserve_replay_soundness() {
        let admin_a = format!("arn:aws:iam::{ACCOUNT}:role/admin-a");
        let admin_b = format!("arn:aws:iam::{ACCOUNT}:user/admin-b");
        let both_approved: BTreeSet<String> = [admin_a.clone(), admin_b.clone()]
            .into_iter()
            .collect();

        // Unconditional Deny completely neutralizes a destructive Allow.
        let uncond_policy = r#"{
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::111122223333:role/deploy"},
                    "Action": "s3:DeleteObject",
                    "Resource": "arn:aws:s3:::northwind-cloudtrail-logs/*"
                },
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:DeleteObject",
                    "Resource": "arn:aws:s3:::northwind-cloudtrail-logs/*"
                }
            ]
        }"#;
        let uncond = analyze_s3_bucket_policy_destructive_allows(
            uncond_policy,
            "northwind-cloudtrail-logs",
            "aws",
            ACCOUNT,
            Some(&both_approved),
        )
        .expect("valid policy");
        assert!(uncond.recorded_allows.is_empty());
        assert!(uncond.unauthorized.is_empty());
        assert!(!uncond.unconditional_s3_denies.is_empty());

        // Two ScopedS3Deny statements together covering an Allow's bucket + object actions MUST
        // merge their exempt ARNs into ONE single union vec in narrowing_arn_sets so offline
        // replay fails if EITHER admin-a or admin-b is removed from approved_log_admin_principals.
        let multi_scoped_policy = format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [
                    {{
                        "Effect": "Allow",
                        "Principal": {{"AWS": "arn:aws:iam::{ACCOUNT}:root"}},
                        "Action": ["s3:DeleteObject", "s3:PutBucketPolicy"],
                        "Resource": [
                            "arn:aws:s3:::northwind-cloudtrail-logs",
                            "arn:aws:s3:::northwind-cloudtrail-logs/*"
                        ]
                    }},
                    {{
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:DeleteObject",
                        "Resource": "arn:aws:s3:::northwind-cloudtrail-logs/*",
                        "Condition": {{"ArnNotEquals": {{"aws:PrincipalArn": "{admin_a}"}}}}
                    }},
                    {{
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:PutBucketPolicy",
                        "Resource": "arn:aws:s3:::northwind-cloudtrail-logs",
                        "Condition": {{"ArnNotEquals": {{"aws:PrincipalArn": "{admin_b}"}}}}
                    }}
                ]
            }}"#
        );
        let multi = analyze_s3_bucket_policy_destructive_allows(
            &multi_scoped_policy,
            "northwind-cloudtrail-logs",
            "aws",
            ACCOUNT,
            Some(&both_approved),
        )
        .expect("valid multi-scoped policy");
        assert!(multi.unauthorized.is_empty());
        assert_eq!(multi.recorded_allows.len(), 1);
        assert_eq!(
            multi.recorded_allows[0].narrowing_arn_sets,
            vec![vec![admin_a.clone(), admin_b.clone()]]
        );

        let inputs = CloudTrailLogProtectionInputs {
            account_id: ACCOUNT.to_owned(),
            region_count: 1,
            active_trail_count: 1,
            any_list_error: false,
            any_unproven: false,
            unconditional_failures: 0,
            min_compliance_retention_days: Some(365),
            iam_read: true,
            any_iam_policy_unread: false,
            iam_holders: Vec::new(),
            omitted_iam_holders: 0,
            bucket_policy_allows: multi.recorded_allows,
        };
        let both_settings = EssentialEightSettings::defaults()
            .with_cloudtrail_min_retention_days(90)
            .with_cloudtrail_log_admin_principals(&[&admin_a, &admin_b]);
        assert_eq!(
            cloudtrail_log_protection_outcome(&inputs, &both_settings.cloudtrail_log_protection),
            Outcome::Passed
        );
        let only_a_settings = EssentialEightSettings::defaults()
            .with_cloudtrail_min_retention_days(90)
            .with_cloudtrail_log_admin_principals(&[&admin_a]);
        assert_eq!(
            cloudtrail_log_protection_outcome(&inputs, &only_a_settings.cloudtrail_log_protection),
            Outcome::Failed
        );
        let only_b_settings = EssentialEightSettings::defaults()
            .with_cloudtrail_min_retention_days(90)
            .with_cloudtrail_log_admin_principals(&[&admin_b]);
        assert_eq!(
            cloudtrail_log_protection_outcome(&inputs, &only_b_settings.cloudtrail_log_protection),
            Outcome::Failed
        );
    }

    #[test]
    fn iam_guard_scoped_s3_deny_union_replay_non_iam_arn_fail_closed_and_trimmable_ordering() {
        let admin_a = format!("arn:aws:iam::{ACCOUNT}:role/admin-a");
        let admin_b = format!("arn:aws:iam::{ACCOUNT}:user/admin-b");
        let sts_assumed = format!("arn:aws:sts::{ACCOUNT}:assumed-role/deploy/session-1");
        let approved: BTreeSet<String> = [admin_a.clone(), admin_b.clone(), sts_assumed.clone()]
            .into_iter()
            .collect();

        let scopes = vec![
            ProtectedScope {
                actions: S3_BUCKET_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Exact(
                    "arn:aws:s3:::audit-bucket".to_owned(),
                )],
            },
            ProtectedScope {
                actions: S3_OBJECT_TAMPER_ACTIONS,
                resources: vec![ProtectedResourceArn::Prefix(
                    "arn:aws:s3:::audit-bucket/".to_owned(),
                )],
            },
        ];

        // Bucket policy with two ScopedS3Deny statements covering PutBucketPolicy (exempt admin-b)
        // and DeleteObject (exempt admin-a).
        let bucket_policy = format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [
                    {{
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:DeleteObject",
                        "Resource": "arn:aws:s3:::audit-bucket/*",
                        "Condition": {{"ArnNotEquals": {{"aws:PrincipalArn": "{admin_a}"}}}}
                    }},
                    {{
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:PutBucketPolicy",
                        "Resource": "arn:aws:s3:::audit-bucket",
                        "Condition": {{"ArnNotEquals": {{"aws:PrincipalArn": "{admin_b}"}}}}
                    }}
                ]
            }}"#
        );
        let parsed = analyze_s3_bucket_policy_destructive_allows(
            &bucket_policy,
            "audit-bucket",
            "aws",
            ACCOUNT,
            Some(&approved),
        )
        .expect("valid bucket policy");
        let mut denies = BTreeMap::new();
        denies.insert("audit-bucket".to_owned(), parsed.s3_deny_summary());

        let authz = Ok(Authorizations::new(vec![
            Authorization::Role(Principal {
                name: "deploy".to_owned(),
                attached: Vec::new(),
                inline: vec![InlinePolicy {
                    name: "s3-ops".to_owned(),
                    document: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject","s3:PutBucketPolicy"],"Resource":["arn:aws:s3:::audit-bucket","arn:aws:s3:::audit-bucket/*"]}]}"#.to_owned(),
                }],
                groups: Vec::new(),
            }),
            Authorization::Role(Principal {
                name: "admin-a".to_owned(),
                attached: Vec::new(),
                inline: vec![InlinePolicy {
                    name: "s3-del".to_owned(),
                    document: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::audit-bucket/*"}]}"#.to_owned(),
                }],
                groups: Vec::new(),
            }),
        ]));

        let mut observed_any = false;
        let mut coverage = Coverage::complete();
        let outcome = build_iam_log_admin_guard_fact(
            &authz,
            &scopes,
            ACCOUNT,
            Some(&denies),
            Some(&approved),
            "CloudTrail or log-bucket modification/deletion permissions",
            &mut observed_any,
            &mut coverage,
        );
        // `deploy` is cleared because both actions are covered by ScopedS3Deny not exempting
        // `deploy`; `admin-a` stays because `admin-a` IS exempted from the DeleteObject Deny.
        assert_eq!(
            outcome.iam_holders,
            vec![RecordedIamLogHolder {
                kind: "role".to_owned(),
                name: "admin-a".to_owned(),
            }]
        );
        assert_eq!(
            outcome.synthetic_bucket_allows,
            vec![RecordedVaultAllow {
                principals: vec![RecordedAllowPrincipal::Any],
                narrowing_arn_sets: vec![vec![admin_a.clone(), admin_b.clone()]],
                has_unjudged_condition: false,
            }]
        );

        // Non-IAM ARN (`arn:aws:sts::...:assumed-role/...`) in ScopedS3Deny MUST fail closed and
        // NOT clear `deploy`, even if that STS ARN is in `approved`.
        let sts_policy = format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [{{
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": ["s3:DeleteObject", "s3:PutBucketPolicy"],
                    "Resource": ["arn:aws:s3:::audit-bucket", "arn:aws:s3:::audit-bucket/*"],
                    "Condition": {{"ArnNotEquals": {{"aws:PrincipalArn": "{sts_assumed}"}}}}
                }}]
            }}"#
        );
        let sts_parsed = analyze_s3_bucket_policy_destructive_allows(
            &sts_policy,
            "audit-bucket",
            "aws",
            ACCOUNT,
            Some(&approved),
        )
        .expect("valid sts policy");
        let mut sts_denies = BTreeMap::new();
        sts_denies.insert("audit-bucket".to_owned(), sts_parsed.s3_deny_summary());
        let sts_outcome = build_iam_log_admin_guard_fact(
            &authz,
            &scopes,
            ACCOUNT,
            Some(&sts_denies),
            Some(&approved),
            "CloudTrail or log-bucket modification/deletion permissions",
            &mut observed_any,
            &mut coverage,
        );
        // Unapproved witness `role deploy` MUST appear BEFORE approved `role admin-a`!
        assert_eq!(
            sts_outcome.iam_holders,
            vec![
                RecordedIamLogHolder {
                    kind: "role".to_owned(),
                    name: "deploy".to_owned(),
                },
                RecordedIamLogHolder {
                    kind: "role".to_owned(),
                    name: "admin-a".to_owned(),
                },
            ]
        );
        assert!(sts_outcome.synthetic_bucket_allows.is_empty());
        assert_eq!(sts_outcome.fact.sentences[0].weight, Weight::Failure);
        assert!(sts_outcome.fact.sentences[0].text.contains("role deploy"));
        assert_eq!(
            sts_outcome.fact.sentences.last().map(|s| s.weight),
            Some(Weight::Info)
        );
    }
}
