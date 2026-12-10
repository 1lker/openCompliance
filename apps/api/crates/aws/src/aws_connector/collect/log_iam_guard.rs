//! Shared IAM identity-policy and S3 bucket-policy guard for log-tampering protection checks:
//! - `aws-cloudtrail-log-protection` (IAN-496, `ISM-1815`)
//! - `aws-cloudwatch-log-group-protection` (IAN-497, `ISM-1815`)
//!
//! Evaluates `iam:GetAccountAuthorizationDetails` snapshots (users, their groups, roles,
//! attached managed policies, and inline policies) and S3 bucket resource policies against
//! protected resource ARNs and approved log-administrator lists. Any missing or unparseable
//! policy document is reported as unread (`insufficient_evidence`), never silently skipped.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::iam::Authorizations;
use crate::aws_connector::{
    essential_eight_constants::normalize_token,
    essential_eight_settings::{
        RecordedAllowPrincipal, RecordedIamLogHolder, RecordedVaultAllow,
        vault_principal_is_approved,
    },
    source::Principal,
};

/// AWS managed AdministratorAccess policy suffix (after partition).
const ADMINISTRATOR_ACCESS: &str = ":iam::aws:policy/AdministratorAccess";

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
    "s3:putobjectlockconfiguration",
    "s3:putbucketversioning",
    "s3:putbucketpolicy",
    "s3:deletebucketpolicy",
    "s3:putbucketpublicaccessblock",
    "s3:deletebucketpublicaccessblock",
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

/// One action-set + protected-resource group checked together in IAM identity policies.
#[derive(Clone, Debug)]
pub(super) struct ProtectedScope<'a> {
    pub(super) actions: &'a [&'a str],
    pub(super) resources: Vec<ProtectedResourceArn>,
}

/// Result of inspecting every IAM user (with inherited groups) and role in [`Authorizations`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct IamLogGuardAnalysis {
    /// Deduplicated, sorted principals holding one or more tamper permissions on the protected
    /// resources, paired with a human-readable label (e.g. `user alice` or `role dev-ops`).
    pub(super) holders: Vec<(RecordedIamLogHolder, String)>,
    /// Managed/inline policies or groups that were missing or failed IAM JSON parsing.
    pub(super) unread_policies: Vec<String>,
}

/// Result of inspecting an S3 bucket policy for `Allow` statements granting destructive or
/// protection-weakening actions on the bucket or its log objects.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct BucketPolicyGuardAnalysis {
    /// Compact replay records for every destructive `Allow` statement.
    pub(super) recorded_allows: Vec<RecordedVaultAllow>,
    /// Statements granting destructive access to principals outside `approved_admins`.
    pub(super) unauthorized: Vec<String>,
    /// Statements whose `aws:PrincipalArn` narrowing condition cannot be statically judged.
    pub(super) unjudged: Vec<String>,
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

/// Exact-case wildcard matcher (`*` matches 0+ chars, `?` matches 1 char).
pub(super) fn wildcard_match_exact(pattern: &str, text: &str) -> bool {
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

/// Case-insensitive wildcard matcher for AWS IAM actions (`*` and `?`).
pub(super) fn wildcard_match_action(pattern: &str, action: &str) -> bool {
    wildcard_match_exact(
        &pattern.trim().to_ascii_lowercase(),
        &action.trim().to_ascii_lowercase(),
    )
}

/// Returns `true` iff there exists at least one string starting with `prefix` that `pattern`
/// matches (e.g. `arn:aws:s3:::bucket/AWSLogs/*` overlaps prefix `arn:aws:s3:::bucket/`, while
/// `arn:aws:s3:::other-bucket/*` does not).
fn wildcard_matches_any_with_prefix(pattern: &str, prefix: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = prefix.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    if dp[t.len()] {
        return true;
    }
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
        if dp[t.len()] {
            return true;
        }
    }
    false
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
) -> bool {
    match (target, is_not_resource) {
        (ProtectedResourceArn::Exact(arn), false) => resources
            .iter()
            .any(|pat| wildcard_match_exact(pat.trim(), arn)),
        (ProtectedResourceArn::Exact(arn), true) => !resources
            .iter()
            .any(|pat| wildcard_match_exact(pat.trim(), arn)),
        (ProtectedResourceArn::Prefix(prefix), false) => resources
            .iter()
            .any(|pat| wildcard_matches_any_with_prefix(pat.trim(), prefix)),
        (ProtectedResourceArn::Prefix(prefix), true) => !resources
            .iter()
            .any(|pat| wildcard_matches_all_with_prefix(pat.trim(), prefix)),
    }
}

fn statement_matches_actions(
    actions: &[String],
    not_actions: &[String],
    has_action: bool,
    targets: &[&str],
) -> bool {
    if has_action {
        targets
            .iter()
            .any(|target| actions.iter().any(|pat| wildcard_match_action(pat, target)))
    } else {
        targets.iter().any(|target| {
            !not_actions
                .iter()
                .any(|pat| wildcard_match_action(pat, target))
        })
    }
}

/// Evaluates an IAM identity policy JSON document against `scopes`.
///
/// Returns `None` if the document is not valid IAM policy JSON (malformed JSON, missing or
/// invalid `Statement`, unknown `Effect`, missing/duplicate `Action`/`NotAction` or
/// `Resource`/`NotResource`).
pub(super) fn iam_policy_grants_any(document: &str, scopes: &[ProtectedScope<'_>]) -> Option<bool> {
    let doc: Value = serde_json::from_str(document).ok()?;
    let statements = match doc.get("Statement")? {
        Value::Array(arr) => arr.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let mut granted = false;
    for stmt in statements {
        let obj = stmt.as_object()?;
        let effect = obj.get("Effect").and_then(Value::as_str)?;
        if effect != "Allow" && effect != "Deny" {
            return None;
        }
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

        if effect != "Allow" {
            continue;
        }

        let res_list = if has_resource {
            &resources
        } else {
            &not_resources
        };
        for scope in scopes {
            if scope.resources.is_empty() {
                continue;
            }
            if !statement_matches_actions(&actions, &not_actions, has_action, scope.actions) {
                continue;
            }
            if scope
                .resources
                .iter()
                .any(|target| target_matches_resource_patterns(target, res_list, has_not_resource))
            {
                granted = true;
            }
        }
    }
    Some(granted)
}

fn inspect_principal_policies(
    authorizations: &Authorizations,
    principal: &Principal,
    scopes: &[ProtectedScope<'_>],
    has_protected_resources: bool,
    through: &str,
    granted: &mut bool,
    unread: &mut Vec<String>,
) {
    for arn in &principal.attached {
        if arn.ends_with(ADMINISTRATOR_ACCESS) {
            if has_protected_resources {
                *granted = true;
            }
            continue;
        }
        match authorizations
            .policy_document(arn)
            .and_then(|doc| iam_policy_grants_any(doc, scopes))
        {
            Some(found) => *granted |= found,
            None => unread.push(format!(
                "{}{through}",
                arn.rsplit('/').next().unwrap_or(arn)
            )),
        }
    }
    for inline in &principal.inline {
        match iam_policy_grants_any(&inline.document, scopes) {
            Some(found) => *granted |= found,
            None => unread.push(format!("inline policy {}{through}", inline.name)),
        }
    }
}

/// Evaluates every IAM user (including inherited group policies) and role in `authorizations`
/// against `scopes`, returning deduplicated, sorted tamper holders and any unreadable policies.
pub(super) fn analyze_iam_log_tampering(
    authorizations: &Authorizations,
    scopes: &[ProtectedScope<'_>],
) -> IamLogGuardAnalysis {
    let has_protected_resources = scopes.iter().any(|s| !s.resources.is_empty());
    let mut holders_map: BTreeMap<RecordedIamLogHolder, String> = BTreeMap::new();
    let mut unread_set: BTreeSet<String> = BTreeSet::new();

    for user in authorizations.users() {
        let name_norm = normalize_token(&user.name);
        let mut granted = false;
        let mut principal_unread = Vec::new();
        inspect_principal_policies(
            authorizations,
            user,
            scopes,
            has_protected_resources,
            "",
            &mut granted,
            &mut principal_unread,
        );
        for group_name in &user.groups {
            match authorizations.group(group_name) {
                Some(group) => inspect_principal_policies(
                    authorizations,
                    group,
                    scopes,
                    has_protected_resources,
                    &format!(" (group {group_name})"),
                    &mut granted,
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
            if granted {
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

    for role in authorizations.roles() {
        let name_norm = normalize_token(&role.name);
        let mut granted = false;
        let mut principal_unread = Vec::new();
        inspect_principal_policies(
            authorizations,
            role,
            scopes,
            has_protected_resources,
            "",
            &mut granted,
            &mut principal_unread,
        );
        if name_norm.is_empty() {
            unread_set.insert("IAM role with empty name".to_owned());
        } else {
            for item in principal_unread {
                unread_set.insert(format!("role {}: {item}", role.name));
            }
            if granted {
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

    IamLogGuardAnalysis {
        holders: holders_map.into_iter().collect(),
        unread_policies: unread_set.into_iter().collect(),
    }
}

fn statement_grants_bucket_tamper(
    obj: &Map<String, Value>,
    bucket_arn: &ProtectedResourceArn,
    object_prefix: &ProtectedResourceArn,
) -> Option<bool> {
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

    let res_list = if has_resource {
        &resources
    } else {
        &not_resources
    };
    let bucket_tamper =
        statement_matches_actions(&actions, &not_actions, has_action, S3_BUCKET_TAMPER_ACTIONS)
            && target_matches_resource_patterns(bucket_arn, res_list, has_not_resource);
    let object_tamper =
        statement_matches_actions(&actions, &not_actions, has_action, S3_OBJECT_TAMPER_ACTIONS)
            && target_matches_resource_patterns(object_prefix, res_list, has_not_resource);

    Some(bucket_tamper || object_tamper)
}

/// Inspects an S3 bucket resource policy for `Allow` statements granting destructive or
/// protection-weakening actions (`s3:DeleteObject*`, `s3:BypassGovernanceRetention`,
/// `s3:PutObjectLockConfiguration`, `s3:PutBucketVersioning`, `s3:PutBucketPolicy`, etc.) on
/// `bucket` (in `partition`).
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

    for (idx, stmt) in statements.into_iter().enumerate() {
        let obj = stmt.as_object()?;
        let effect = obj.get("Effect").and_then(Value::as_str)?;
        if effect != "Allow" && effect != "Deny" {
            return None;
        }
        let grants_tamper = statement_grants_bucket_tamper(obj, &bucket_arn, &object_prefix)?;
        if effect != "Allow" || !grants_tamper {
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
    use std::collections::BTreeSet;

    use super::{
        CLOUDTRAIL_TAMPER_ACTIONS, CLOUDWATCH_LOGS_TAMPER_ACTIONS, ProtectedResourceArn,
        ProtectedScope, S3_BUCKET_TAMPER_ACTIONS, S3_OBJECT_TAMPER_ACTIONS,
        analyze_iam_log_tampering, analyze_s3_bucket_policy_destructive_allows,
        iam_policy_grants_any, wildcard_matches_any_with_prefix,
    };
    use crate::aws_connector::{
        collect::iam::Authorizations,
        essential_eight_settings::RecordedIamLogHolder,
        source::{Authorization, InlinePolicy, ManagedPolicy, Principal},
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
        assert_eq!(iam_policy_grants_any(unrelated, &scopes), Some(false));

        // Delete on CloudTrail bucket sub-prefix must trigger.
        let sub_prefix = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject*","Resource":"arn:aws:s3:::org-audit-bucket/AWSLogs/*"}]}"#;
        assert_eq!(iam_policy_grants_any(sub_prefix, &scopes), Some(true));

        // NotAction excluding only s3:GetObject still grants cloudtrail:StopLogging.
        let not_action = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":"s3:GetObject","Resource":"*"}]}"#;
        assert_eq!(iam_policy_grants_any(not_action, &scopes), Some(true));

        // NotResource excluding only a single file inside the bucket still allows deleting other objects.
        let partial_not_resource = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","NotResource":"arn:aws:s3:::org-audit-bucket/keep.txt"}]}"#;
        assert_eq!(
            iam_policy_grants_any(partial_not_resource, &scopes),
            Some(true)
        );

        // NotResource excluding the entire bucket object prefix does not grant object delete on the bucket.
        let full_not_resource = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","NotResource":"arn:aws:s3:::org-audit-bucket/*"}]}"#;
        assert_eq!(
            iam_policy_grants_any(full_not_resource, &scopes),
            Some(false)
        );

        // Malformed JSON or missing Resource returns None (unread).
        assert_eq!(iam_policy_grants_any("{not-json", &scopes), None);
        let no_resource = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cloudtrail:StopLogging"}]}"#;
        assert_eq!(iam_policy_grants_any(no_resource, &scopes), None);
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

        let result = analyze_iam_log_tampering(&authz, &scopes);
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
                    "Action": "s3:PutObjectLockConfiguration",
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
}
