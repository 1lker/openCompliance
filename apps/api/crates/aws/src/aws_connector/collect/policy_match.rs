//! Shared IAM identity-policy and AWS resource-policy matching helpers used by
//! [`super::log_iam_guard`] (`aws-cloudtrail-log-protection`,
//! `aws-cloudwatch-log-group-protection`) and [`super::essential_eight_backup`]
//! (`aws-backup-vault-access-controls`).
//!
//! Centralizes AWS partition lookup, IAM wildcard and `${...}` variable pattern compilation,
//! statement parsing, `Principal`/`NotPrincipal` extraction, `aws:PrincipalArn` Allow-narrowing
//! parsing, and negated `aws:PrincipalArn` Deny classification.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::aws_connector::{
    essential_eight_constants::normalize_token,
    essential_eight_settings::{RecordedAllowPrincipal, vault_principal_is_approved},
};

/// Single token of a compiled IAM wildcard/resource pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PatToken {
    Literal(char),
    AnyChar,
    AnySeq,
}

/// Compiled IAM `Resource` / `NotResource` pattern with `${...}` policy-variable expansion.
#[derive(Clone, Debug)]
pub(super) struct CompiledPattern {
    pub(super) tokens: Vec<PatToken>,
    pub(super) has_unresolved_var: bool,
}

/// Parsed IAM policy statement `Effect`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StatementEffect {
    Allow,
    Deny,
}

/// Parsed `aws:PrincipalArn` narrowing clauses from a resource-policy `Allow` statement's
/// `Condition` block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct AllowPrincipalArnNarrowing {
    pub(super) narrowing_arn_sets: Vec<Vec<String>>,
    pub(super) has_unjudged_condition: bool,
    pub(super) unjudged_reason: Option<String>,
}

impl AllowPrincipalArnNarrowing {
    /// Returns `true` iff at least one exact `aws:PrincipalArn` condition set constrains the
    /// statement exclusively to principals in `approved_admins`.
    pub(super) fn is_narrowed_to_approved(
        &self,
        account_id: &str,
        approved_admins: &BTreeSet<String>,
    ) -> bool {
        self.narrowing_arn_sets.iter().any(|set| {
            !set.is_empty()
                && set
                    .iter()
                    .all(|arn| vault_principal_is_approved(arn, account_id, approved_admins))
        })
    }
}

/// Extracted `Principal` / `NotPrincipal` entries from a resource-policy `Allow` statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ExtractedAllowPrincipals {
    pub(super) recorded: Vec<RecordedAllowPrincipal>,
    pub(super) display: Vec<String>,
    pub(super) is_not_principal: bool,
}

/// Classification of a wildcard-principal resource-policy `Deny` statement's `Condition` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum NegatedPrincipalArnDeny {
    /// No `Condition` or empty `{}`: denies every principal unconditionally.
    Unconditional,
    /// Only negated `aws:PrincipalArn` operators exempting the listed ARNs.
    ExemptArns(Vec<String>),
    /// Any other condition operator, key, or unparseable/disallowed exempt ARN list.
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

/// Parses an IAM policy JSON field that may be omitted, a single string, or an array of strings.
pub(super) fn json_string_list(value: Option<&Value>) -> Option<Vec<String>> {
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

/// Parses `Statement` from a policy JSON document as a list of statement objects.
///
/// When `allow_empty` is `false` (resource policies), an empty `"Statement": []` returns `None`.
pub(super) fn parse_policy_statements(
    doc: &Value,
    allow_empty: bool,
) -> Option<Vec<&Map<String, Value>>> {
    let raw = match doc.get("Statement")? {
        Value::Array(arr) if allow_empty || !arr.is_empty() => arr.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    raw.into_iter().map(Value::as_object).collect()
}

/// Parses the required `Effect` (`"Allow"` or `"Deny"`) of a statement object.
pub(super) fn parse_statement_effect(obj: &Map<String, Value>) -> Option<StatementEffect> {
    match obj.get("Effect").and_then(Value::as_str)? {
        "Allow" => Some(StatementEffect::Allow),
        "Deny" => Some(StatementEffect::Deny),
        _ => None,
    }
}

/// Human-readable 1-based statement label, including `Sid` when non-empty.
pub(super) fn statement_label(obj: &Map<String, Value>, idx: usize) -> String {
    match obj.get("Sid").and_then(Value::as_str) {
        Some(sid) if !sid.is_empty() => format!("statement {} ({sid})", idx + 1),
        _ => format!("statement {}", idx + 1),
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
pub(super) fn compile_resource_pattern(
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
                            let var_name =
                                inner.split_once(',').map_or(inner, |(name, _)| name).trim();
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

pub(super) fn tokens_match_exact(tokens: &[PatToken], text: &str) -> bool {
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
pub(super) fn tokens_match_any_with_prefix(tokens: &[PatToken], prefix: &str) -> bool {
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
pub(super) fn tokens_match_all_with_prefix(tokens: &[PatToken], prefix: &str) -> bool {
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

/// Wildcard matcher (`*` and `?`) with exact character comparison.
pub(super) fn wildcard_match_exact(pattern: &str, text: &str) -> bool {
    let mut tokens = Vec::new();
    push_plain_wildcard_tokens(pattern, &mut tokens);
    tokens_match_exact(&tokens, text)
}

/// Case-insensitive wildcard matcher for AWS IAM actions (`*` and `?`).
pub(super) fn wildcard_match_action(pattern: &str, action: &str) -> bool {
    let mut tokens = Vec::new();
    push_plain_wildcard_tokens(&pattern.trim().to_ascii_lowercase(), &mut tokens);
    tokens_match_exact(&tokens, &action.trim().to_ascii_lowercase())
}

/// Returns `true` when `pattern` matches `prefix + suffix` for every arbitrary `suffix`.
pub(super) fn wildcard_matches_all_with_prefix(pattern: &str, prefix: &str) -> bool {
    let mut tokens = Vec::new();
    push_plain_wildcard_tokens(pattern, &mut tokens);
    tokens_match_all_with_prefix(&tokens, prefix)
}

#[cfg(test)]
pub(super) fn wildcard_matches_any_with_prefix(pattern: &str, prefix: &str) -> bool {
    let mut tokens = Vec::new();
    push_plain_wildcard_tokens(pattern, &mut tokens);
    tokens_match_any_with_prefix(&tokens, prefix)
}

/// Returns the indices in `targets` matched by a statement's `Action` or `NotAction` list.
pub(super) fn statement_matching_action_indices(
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

/// Builds a `u8` bitmask of `targets` matched by `actions` (case-insensitive IAM wildcards).
pub(super) fn action_mask_u8(actions: &[String], targets: &[&str]) -> u8 {
    let mut mask = 0u8;
    for (idx, target) in targets.iter().enumerate() {
        if idx < 8 && actions.iter().any(|pat| wildcard_match_action(pat, target)) {
            mask |= 1u8 << idx;
        }
    }
    mask
}

/// Converts action indices (< 16) into a `u16` bitmask.
pub(super) fn action_indices_to_mask_u16(indices: &[usize]) -> u16 {
    let mut mask = 0u16;
    for &idx in indices {
        if idx < 16 {
            mask |= 1u16 << idx;
        }
    }
    mask
}

/// Checks whether a non-`AWS` principal entry (e.g. `Service`, `Federated`) is explicitly approved.
pub(super) fn non_aws_principal_is_approved(raw: &str, approved: &BTreeSet<String>) -> bool {
    let norm = normalize_token(raw);
    !norm.is_empty()
        && norm != "*"
        && !norm.contains(['*', '?'])
        && !norm.contains("${")
        && approved.contains(&norm)
}

/// Checks whether one extracted resource-policy `Allow` principal is approved.
pub(super) fn allow_principal_is_approved(
    principal: &RecordedAllowPrincipal,
    account_id: &str,
    approved: &BTreeSet<String>,
) -> bool {
    match principal {
        RecordedAllowPrincipal::Any => false,
        RecordedAllowPrincipal::Aws { value } => {
            vault_principal_is_approved(value, account_id, approved)
        }
        RecordedAllowPrincipal::Other { value } => non_aws_principal_is_approved(value, approved),
    }
}

/// Parses `aws:PrincipalArn` narrowing clauses from a resource-policy `Allow` statement's
/// `Condition` block. Returns `None` if `Condition` is malformed JSON.
pub(super) fn parse_allow_principal_arn_condition(
    condition: Option<&Value>,
) -> Option<AllowPrincipalArnNarrowing> {
    let mut parsed = AllowPrincipalArnNarrowing::default();
    let Some(cond_val) = condition else {
        return Some(parsed);
    };
    let cond_map = cond_val.as_object()?;
    for (op, keys) in cond_map {
        let key_map = keys.as_object()?;
        for (key, raw_vals) in key_map {
            if !key.eq_ignore_ascii_case("aws:principalarn") {
                continue;
            }
            let vals = json_string_list(Some(raw_vals))?;
            if vals.is_empty() {
                parsed.has_unjudged_condition = true;
                parsed
                    .unjudged_reason
                    .get_or_insert_with(|| format!("{op} on {key}"));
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
                    parsed.has_unjudged_condition = true;
                    parsed
                        .unjudged_reason
                        .get_or_insert_with(|| format!("{op} on {key}"));
                } else {
                    parsed.narrowing_arn_sets.push(vals);
                }
            } else if !negated_or_if_exists {
                parsed.has_unjudged_condition = true;
                parsed
                    .unjudged_reason
                    .get_or_insert_with(|| format!("{op} on {key}"));
            }
        }
    }
    Some(parsed)
}

/// Extracts `Principal` or `NotPrincipal` entries from a resource-policy `Allow` statement.
/// Returns `None` if both/neither are present or the principal shape is invalid.
pub(super) fn extract_allow_principals(
    obj: &Map<String, Value>,
) -> Option<ExtractedAllowPrincipals> {
    match (obj.get("Principal"), obj.get("NotPrincipal")) {
        (None, Some(_)) => Some(ExtractedAllowPrincipals {
            recorded: vec![RecordedAllowPrincipal::Any],
            display: vec!["NotPrincipal".to_owned()],
            is_not_principal: true,
        }),
        (Some(principal_val), None) => match principal_val {
            Value::String(s) if s == "*" => Some(ExtractedAllowPrincipals {
                recorded: vec![RecordedAllowPrincipal::Any],
                display: vec!["*".to_owned()],
                is_not_principal: false,
            }),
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
                Some(ExtractedAllowPrincipals {
                    recorded,
                    display,
                    is_not_principal: false,
                })
            }
            _ => None,
        },
        _ => None,
    }
}

/// Returns `true` iff a resource-policy `Deny` statement targets every principal via wildcard `*`.
///
/// When `allow_multi_aws_array` is `false`, `Principal` must be `"*"`, `{"AWS": "*"}`, or
/// `{"AWS": ["*"]}` with no sibling keys; when `true`, any `{"AWS": [..., "*", ...]}` array
/// containing `"*"` also qualifies.
pub(super) fn deny_principal_is_wildcard(
    obj: &Map<String, Value>,
    allow_multi_aws_array: bool,
) -> bool {
    if obj.contains_key("NotPrincipal") {
        return false;
    }
    match obj.get("Principal") {
        Some(Value::String(s)) => s == "*",
        Some(Value::Object(kinds)) if allow_multi_aws_array => {
            kinds.get("AWS").is_some_and(|v| match v {
                Value::String(s) => s == "*",
                Value::Array(items) => items.iter().any(|x| x.as_str() == Some("*")),
                _ => false,
            })
        }
        Some(Value::Object(kinds)) if kinds.len() == 1 => match kinds.get("AWS") {
            Some(Value::String(s)) => s == "*",
            Some(Value::Array(items)) => items.len() == 1 && items[0].as_str() == Some("*"),
            _ => false,
        },
        _ => false,
    }
}

/// Classifies a resource-policy `Deny` statement's `Condition` block into unconditional deny,
/// negated `aws:PrincipalArn`-scoped deny, or not-qualified.
///
/// Returns `None` if `Condition` or an operator map is not a JSON object. When `strict_exact_arn`
/// is `true`, every exempted ARN must start with `arn:` and contain no wildcards or `${...}`,
/// and the returned list is deduplicated and sorted.
pub(super) fn classify_negated_principal_arn_deny(
    obj: &Map<String, Value>,
    strict_exact_arn: bool,
) -> Option<NegatedPrincipalArnDeny> {
    let Some(cond_val) = obj.get("Condition") else {
        return Some(NegatedPrincipalArnDeny::Unconditional);
    };
    let cond_map = cond_val.as_object()?;
    if cond_map.is_empty() {
        return Some(NegatedPrincipalArnDeny::Unconditional);
    }

    let mut strict_set: BTreeSet<String> = BTreeSet::new();
    let mut raw_list: Vec<String> = Vec::new();
    for (op, keys_val) in cond_map {
        let keys_map = keys_val.as_object()?;
        if !matches!(
            op.as_str(),
            "ArnNotEquals" | "ArnNotLike" | "StringNotEquals" | "StringNotLike"
        ) || keys_map.is_empty()
        {
            return Some(NegatedPrincipalArnDeny::NotQualified);
        }
        for (key, raw_vals) in keys_map {
            if !key.eq_ignore_ascii_case("aws:principalarn") {
                return Some(NegatedPrincipalArnDeny::NotQualified);
            }
            let Some(vals) = json_string_list(Some(raw_vals)) else {
                return Some(NegatedPrincipalArnDeny::NotQualified);
            };
            if vals.is_empty() {
                return Some(NegatedPrincipalArnDeny::NotQualified);
            }
            if strict_exact_arn {
                for raw in vals {
                    let trimmed = raw.trim();
                    if trimmed.is_empty()
                        || trimmed.contains(['*', '?'])
                        || trimmed.contains("${")
                        || !trimmed.starts_with("arn:")
                    {
                        return Some(NegatedPrincipalArnDeny::NotQualified);
                    }
                    strict_set.insert(trimmed.to_owned());
                }
            } else {
                raw_list.extend(vals);
            }
        }
    }

    let exempt = if strict_exact_arn {
        strict_set.into_iter().collect()
    } else {
        raw_list
    };
    if exempt.is_empty() {
        Some(NegatedPrincipalArnDeny::NotQualified)
    } else {
        Some(NegatedPrincipalArnDeny::ExemptArns(exempt))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn wildcard_helpers_match_exact_actions_and_prefixes() {
        assert!(wildcard_match_action("s3:Delete*", "S3:DeleteObject"));
        assert!(!wildcard_match_action("s3:Get*", "s3:DeleteObject"));
        assert!(wildcard_matches_all_with_prefix(
            "arn:aws:backup:us-east-1:111122223333:recovery-point:*",
            "arn:aws:backup:us-east-1:111122223333:recovery-point:"
        ));
        assert!(!wildcard_matches_all_with_prefix(
            "arn:aws:backup:us-east-1:111122223333:recovery-point:rp-1",
            "arn:aws:backup:us-east-1:111122223333:recovery-point:"
        ));
        assert!(wildcard_matches_any_with_prefix(
            "arn:aws:s3:::audit-logs/AWSLogs/*",
            "arn:aws:s3:::audit-logs/"
        ));
        assert!(!wildcard_matches_any_with_prefix(
            "arn:aws:s3:::audit-logs-dev/*",
            "arn:aws:s3:::audit-logs/"
        ));
    }

    #[test]
    fn aws_partition_maps_all_partitions() {
        assert_eq!(aws_partition("us-east-1"), "aws");
        assert_eq!(aws_partition("cn-north-1"), "aws-cn");
        assert_eq!(aws_partition("us-gov-west-1"), "aws-us-gov");
        assert_eq!(aws_partition("us-iso-east-1"), "aws-iso");
        assert_eq!(aws_partition("us-isob-east-1"), "aws-iso-b");
        assert_eq!(aws_partition("eu-isoe-west-1"), "aws-iso-e");
        assert_eq!(aws_partition("us-isof-south-1"), "aws-iso-f");
        assert_eq!(aws_partition("eusc-de-east-1"), "aws-eusc");
    }

    #[test]
    fn allow_condition_and_deny_classification_preserve_strict_semantics() {
        let cond = json!({
            "ArnEquals": {
                "aws:PrincipalArn": "arn:aws:iam::111122223333:role/LogAdmin"
            }
        });
        let parsed = parse_allow_principal_arn_condition(Some(&cond)).unwrap();
        assert_eq!(
            parsed.narrowing_arn_sets,
            vec![vec!["arn:aws:iam::111122223333:role/LogAdmin".to_owned()]]
        );
        assert!(!parsed.has_unjudged_condition);

        let stmt = json!({
            "Effect": "Deny",
            "Principal": "*",
            "Condition": {
                "ArnNotEquals": {
                    "aws:PrincipalArn": ["arn:aws:iam::111122223333:role/LogAdmin"]
                }
            }
        });
        assert_eq!(
            classify_negated_principal_arn_deny(stmt.as_object().unwrap(), true),
            Some(NegatedPrincipalArnDeny::ExemptArns(vec![
                "arn:aws:iam::111122223333:role/LogAdmin".to_owned()
            ]))
        );

        let wildcard_exempt = json!({
            "Effect": "Deny",
            "Principal": "*",
            "Condition": {
                "ArnNotLike": {
                    "aws:PrincipalArn": "arn:aws:iam::111122223333:role/Admin*"
                }
            }
        });
        assert_eq!(
            classify_negated_principal_arn_deny(wildcard_exempt.as_object().unwrap(), true),
            Some(NegatedPrincipalArnDeny::NotQualified)
        );
        assert_eq!(
            classify_negated_principal_arn_deny(wildcard_exempt.as_object().unwrap(), false),
            Some(NegatedPrincipalArnDeny::ExemptArns(vec![
                "arn:aws:iam::111122223333:role/Admin*".to_owned()
            ]))
        );
    }
}
