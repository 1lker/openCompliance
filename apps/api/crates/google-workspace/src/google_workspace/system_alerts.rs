//! Google Workspace system-defined security alert rules read through the Cloud Identity Policy
//! API (`rule.system_defined_alerts`), and the rule that judges whether required security alerts
//! are active, deliver to Alert Center, and email monitored recipients.
//!
//! Only a super administrator can read policies through the Cloud Identity Policy API, so a
//! refusal is insufficient evidence and never a pass. A listing that did not finish gives no
//! policies at all, so the rule never judges a truncated or partial page set.
//!
//! Published API references (read 2026-12-07):
//! - `policies.list` (`GET https://cloudidentity.googleapis.com/v1/policies`, CEL filter,
//!   `pageSize` default 50 / max 100, `nextPageToken`, `cloud-identity.policies.readonly` scope):
//!   <https://docs.cloud.google.com/identity/docs/reference/rest/v1/policies/list>
//! - `rule.system_defined_alerts` schema (`display_name`, `description`, `state`,
//!   `action.alertCenterAction.alertCenterConfig.{status,severity}`,
//!   `action.alertCenterAction.recipients`; read-only):
//!   <https://docs.cloud.google.com/identity/docs/concepts/supported-policy-api-settings>

use std::collections::{BTreeMap, BTreeSet};

use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{
    COLLECTION_TIMEOUT, Directory, Outcome, POLICY_SCOPE, SourceError, bearer, policy::Policy,
    valid_customer,
};

/// The Cloud Identity Policy API setting type for Workspace system-defined alert rules.
pub const SETTING: &str = "rule.system_defined_alerts";

/// Partial-response field selector for `policies.list`.
const FIELDS: &str = "policies(name,customer,type,setting),nextPageToken";

/// Maximum `pageSize` documented by Cloud Identity `policies.list` (default 50, max 100):
/// <https://docs.cloud.google.com/identity/docs/reference/rest/v1/policies/list>.
pub const PAGE_SIZE: &str = "100";

/// RFC 1035 maximum DNS domain name length in octets and per-label maximum length.
const MAX_DNS_DOMAIN_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;

/// Operational state of a system-defined security alert rule (`setting.value.state`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertRuleState {
    Active,
    Inactive,
    /// Missing, unrecognized, or malformed state; never treated as active.
    Unknown(String),
}

impl AlertRuleState {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Active => "ACTIVE",
            Self::Inactive => "INACTIVE",
            Self::Unknown(other) => other.as_str(),
        }
    }
}

/// Alert Center delivery status (`setting.value.action.alertCenterAction.alertCenterConfig.status`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertCenterStatus {
    Enabled,
    Disabled,
    /// Missing, unrecognized, or malformed status; never treated as enabled.
    Unknown(String),
}

impl AlertCenterStatus {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Enabled => "ENABLED",
            Self::Disabled => "DISABLED",
            Self::Unknown(other) => other.as_str(),
        }
    }
}

/// One decoded `rule.system_defined_alerts` policy returned by Cloud Identity `policies.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemAlertPolicy {
    pub name: String,
    pub setting_type: String,
    pub display_name: String,
    pub description: Option<String>,
    pub state: AlertRuleState,
    pub alert_center_status: AlertCenterStatus,
    pub alert_center_severity: Option<String>,
    /// Normalized (trimmed, lowercased, deduplicated, sorted) non-empty email recipients when
    /// `action.alertCenterAction` and `recipients` decoded cleanly; `None` when `action`,
    /// `alertCenterAction`, or `recipients` was missing or malformed.
    pub recipients: Option<Vec<String>>,
    /// True when any documented field in `setting.value` was malformed or unrecognized.
    pub unreadable: bool,
}

impl SystemAlertPolicy {
    /// Whether this policy lacks a readable `display_name` (for example missing or non-object
    /// `setting.value`, or missing, empty, non-string, or control-character `display_name`),
    /// preventing reliable matching against operator-required alert rule names.
    pub fn is_unidentifiable(&self) -> bool {
        self.display_name.trim().is_empty() || self.display_name.chars().any(char::is_control)
    }
}

/// What one collection read from Cloud Identity `rule.system_defined_alerts` policies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemAlertsReading {
    pub policies: Result<Vec<SystemAlertPolicy>, SourceError>,
}

impl SystemAlertsReading {
    /// A reading that failed before the policy listing completed.
    pub fn unread(error: SourceError) -> Self {
        Self {
            policies: Err(error),
        }
    }
}

/// CEL filter limiting `policies.list` to `rule.system_defined_alerts` policies of `customer_id`:
/// <https://docs.cloud.google.com/identity/docs/reference/rest/v1/policies/list>.
fn filter(customer_id: &str) -> String {
    let pattern = SETTING.replace('.', r"\\.");
    format!(
        "customer == \"customers/{customer_id}\" && setting.type.matches('^(settings/)?{pattern}$')"
    )
}

/// Decodes one Cloud Identity `Policy` whose setting type is `rule.system_defined_alerts`.
pub fn decode_policy(policy: &Policy) -> SystemAlertPolicy {
    let mut unreadable = false;
    let Some(value) = policy
        .setting
        .value
        .as_ref()
        .and_then(serde_json::Value::as_object)
    else {
        return SystemAlertPolicy {
            name: policy.name.clone(),
            setting_type: policy.setting.kind.clone(),
            display_name: String::new(),
            description: None,
            state: AlertRuleState::Unknown("missing".to_owned()),
            alert_center_status: AlertCenterStatus::Unknown("missing".to_owned()),
            alert_center_severity: None,
            recipients: None,
            unreadable: true,
        };
    };

    // Google's reference writes the field as `display_name`; its JSON answers use camelCase for
    // the fields next to it, so both spellings are read.
    let display_name = match value
        .get("display_name")
        .or_else(|| value.get("displayName"))
    {
        Some(serde_json::Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || text.chars().any(char::is_control) {
                unreadable = true;
                String::new()
            } else {
                trimmed.to_owned()
            }
        }
        None | Some(serde_json::Value::Null) | Some(_) => {
            unreadable = true;
            String::new()
        }
    };

    let description = match value.get("description") {
        Some(serde_json::Value::String(text)) => {
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        None | Some(serde_json::Value::Null) => None,
        Some(_) => {
            unreadable = true;
            None
        }
    };

    let state = match value.get("state") {
        Some(serde_json::Value::String(text)) => match text.trim() {
            "ACTIVE" => AlertRuleState::Active,
            "INACTIVE" => AlertRuleState::Inactive,
            other => {
                unreadable = true;
                AlertRuleState::Unknown(if other.is_empty() {
                    "empty".to_owned()
                } else {
                    other.to_owned()
                })
            }
        },
        None | Some(serde_json::Value::Null) => {
            unreadable = true;
            AlertRuleState::Unknown("missing".to_owned())
        }
        Some(_) => {
            unreadable = true;
            AlertRuleState::Unknown("malformed".to_owned())
        }
    };

    let (alert_center_status, alert_center_severity, recipients) = match value.get("action") {
        Some(serde_json::Value::Object(action)) => match action.get("alertCenterAction") {
            Some(serde_json::Value::Object(alert_center_action)) => {
                let (status, severity) = match alert_center_action.get("alertCenterConfig") {
                    Some(serde_json::Value::Object(config)) => {
                        let status = match config.get("status") {
                            Some(serde_json::Value::String(text)) => match text.trim() {
                                "ENABLED" => AlertCenterStatus::Enabled,
                                "DISABLED" => AlertCenterStatus::Disabled,
                                other => {
                                    unreadable = true;
                                    AlertCenterStatus::Unknown(if other.is_empty() {
                                        "empty".to_owned()
                                    } else {
                                        other.to_owned()
                                    })
                                }
                            },
                            None | Some(serde_json::Value::Null) => {
                                unreadable = true;
                                AlertCenterStatus::Unknown("missing".to_owned())
                            }
                            Some(_) => {
                                unreadable = true;
                                AlertCenterStatus::Unknown("malformed".to_owned())
                            }
                        };
                        let severity = match config.get("severity") {
                            Some(serde_json::Value::String(text)) => {
                                let trimmed = text.trim();
                                (!trimmed.is_empty()).then(|| trimmed.to_owned())
                            }
                            None | Some(serde_json::Value::Null) => None,
                            Some(_) => {
                                unreadable = true;
                                None
                            }
                        };
                        (status, severity)
                    }
                    None | Some(serde_json::Value::Null) => {
                        unreadable = true;
                        (AlertCenterStatus::Unknown("missing".to_owned()), None)
                    }
                    Some(_) => {
                        unreadable = true;
                        (AlertCenterStatus::Unknown("malformed".to_owned()), None)
                    }
                };
                let recipients = match alert_center_action.get("recipients") {
                    // Proto3 JSON frequently omits empty repeated fields.
                    None | Some(serde_json::Value::Null) => Some(Vec::new()),
                    Some(serde_json::Value::Array(items)) => {
                        let mut parsed = BTreeSet::new();
                        let mut malformed = false;
                        for item in items {
                            match item {
                                serde_json::Value::String(email) => {
                                    let trimmed = email.trim();
                                    if email.chars().any(char::is_control)
                                        || !valid_email_address(trimmed)
                                    {
                                        malformed = true;
                                    } else {
                                        parsed.insert(trimmed.to_ascii_lowercase());
                                    }
                                }
                                _ => {
                                    malformed = true;
                                }
                            }
                        }
                        if malformed {
                            unreadable = true;
                            None
                        } else {
                            Some(parsed.into_iter().collect())
                        }
                    }
                    Some(_) => {
                        unreadable = true;
                        None
                    }
                };
                (status, severity, recipients)
            }
            None | Some(serde_json::Value::Null) => {
                unreadable = true;
                (AlertCenterStatus::Unknown("missing".to_owned()), None, None)
            }
            Some(_) => {
                unreadable = true;
                (
                    AlertCenterStatus::Unknown("malformed".to_owned()),
                    None,
                    None,
                )
            }
        },
        None | Some(serde_json::Value::Null) => {
            unreadable = true;
            (AlertCenterStatus::Unknown("missing".to_owned()), None, None)
        }
        Some(_) => {
            unreadable = true;
            (
                AlertCenterStatus::Unknown("malformed".to_owned()),
                None,
                None,
            )
        }
    };

    SystemAlertPolicy {
        name: policy.name.clone(),
        setting_type: policy.setting.kind.clone(),
        display_name,
        description,
        state,
        alert_center_status,
        alert_center_severity,
        recipients,
        unreadable,
    }
}

/// A name from Google's answer as it may be logged: letters, digits, `_`, `.` and `/`, at most 64.
fn shape(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/'))
        .take(64)
        .collect()
}

impl Directory {
    /// Lists every `rule.system_defined_alerts` policy of `customer_id`. Returns
    /// [`SourceError::InvalidResponse`] if Google returns a policy with an empty name, another
    /// customer's resource name, another setting type, or conflicting entries for the same name.
    pub(super) async fn list_system_alert_policies(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<SystemAlertPolicy>, SourceError> {
        let cel = filter(customer_id);
        let policies: Vec<Policy> = self
            .pages_at(
                self.policy_url(),
                FIELDS,
                &[("filter", cel.as_str()), ("pageSize", PAGE_SIZE)],
                authorization,
                deadline,
            )
            .await?;
        let customer = format!("customers/{customer_id}");
        let mut by_name: BTreeMap<String, SystemAlertPolicy> = BTreeMap::new();
        for policy in policies {
            if policy.name.is_empty()
                || policy.customer != customer
                || policy.setting.kind.trim_start_matches("settings/") != SETTING
            {
                tracing::warn!(
                    named = !policy.name.is_empty(),
                    own_customer = policy.customer == customer,
                    setting = %shape(&policy.setting.kind),
                    "Google returned an alert rule policy outside what was asked for"
                );
                return Err(SourceError::InvalidResponse);
            }
            let decoded = decode_policy(&policy);
            if decoded.is_unidentifiable() {
                // Field names only, never their values: enough to see how Google spells them.
                let fields = policy
                    .setting
                    .value
                    .as_ref()
                    .and_then(serde_json::Value::as_object)
                    .map(|value| {
                        value
                            .keys()
                            .take(12)
                            .map(|key| shape(key))
                            .collect::<Vec<_>>()
                            .join(",")
                    });
                tracing::warn!(
                    fields = fields.as_deref().unwrap_or("not an object"),
                    "Google returned an alert rule policy without a readable name"
                );
                return Err(SourceError::InvalidResponse);
            }
            match by_name.get(&decoded.name) {
                Some(seen) if *seen != decoded => {
                    tracing::warn!(
                        "Google returned two different alert rule policies under one name"
                    );
                    return Err(SourceError::InvalidResponse);
                }
                Some(_) => {}
                None => {
                    by_name.insert(decoded.name.clone(), decoded);
                }
            }
        }
        Ok(by_name.into_values().collect())
    }

    /// Reads every `rule.system_defined_alerts` policy of `customer_id`, reusing
    /// [`POLICY_SCOPE`] without requiring any new OAuth scope.
    pub async fn read_system_alert_policies(
        &self,
        customer_id: &str,
        granted: &[String],
        access_token: &str,
    ) -> SystemAlertsReading {
        if !valid_customer(customer_id) {
            return SystemAlertsReading::unread(SourceError::Configuration);
        }
        let authorization = match bearer(access_token) {
            Ok(authorization) => authorization,
            Err(error) => return SystemAlertsReading::unread(error),
        };
        if !granted.iter().any(|item| item == POLICY_SCOPE) {
            return SystemAlertsReading::unread(SourceError::ScopeDenied);
        }
        let deadline = tokio::time::Instant::now() + COLLECTION_TIMEOUT;
        let policies = tokio::time::timeout_at(
            deadline,
            self.list_system_alert_policies(customer_id, &authorization, deadline),
        )
        .await
        .unwrap_or(Err(SourceError::Unavailable));
        SystemAlertsReading { policies }
    }
}

/// Whether `raw` is a valid required system-defined alert rule name or policy identifier:
/// non-empty when trimmed and free of control characters.
pub fn valid_required_rule_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty() && !trimmed.chars().any(char::is_control)
}

fn valid_dns_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > MAX_DNS_DOMAIN_LEN || !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        let bytes = label.as_bytes();
        (1..=MAX_DNS_LABEL_LEN).contains(&bytes.len())
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    })
}

fn valid_email_local_part(local: &str) -> bool {
    if local.is_empty() || local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    local
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&byte))
}

fn valid_email_address(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    match trimmed.split_once('@') {
        Some((local, domain)) => {
            !domain.contains('@') && valid_email_local_part(local) && valid_dns_domain(domain)
        }
        None => false,
    }
}

/// Whether `raw` is an approved security recipient email (`local@domain`) or domain
/// (`example.com` or `@example.com`), free of whitespace and control characters.
pub fn valid_recipient_or_domain(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    match trimmed.split_once('@') {
        Some(("", domain)) => valid_dns_domain(domain),
        Some((local, domain)) => {
            !domain.contains('@') && valid_email_local_part(local) && valid_dns_domain(domain)
        }
        None => valid_dns_domain(trimmed),
    }
}

/// Whether `recipient` (an email address) matches at least one approved email or domain entry in
/// `approved`. Comparison is ASCII case-insensitive with exact domain matching (a domain entry
/// `example.com` or `@example.com` never matches `evil-example.com` or `sub.example.com`).
pub fn recipient_matches_approved(recipient: &str, approved: &[String]) -> bool {
    let recipient_lower = recipient.trim().to_ascii_lowercase();
    let recipient_domain = recipient_lower
        .split_once('@')
        .filter(|(local, domain)| !local.is_empty() && !domain.is_empty() && !domain.contains('@'))
        .map(|(_, domain)| domain);
    approved.iter().any(|entry| {
        let entry_lower = entry.trim().to_ascii_lowercase();
        if let Some(domain) = entry_lower.strip_prefix('@') {
            recipient_domain == Some(domain)
        } else if entry_lower.contains('@') {
            recipient_lower == entry_lower
        } else {
            recipient_domain == Some(entry_lower.as_str())
        }
    })
}

/// Whether `policy` matches an operator-required alert rule identifier `required` (compared ASCII
/// case-insensitively against `display_name`, full policy resource `name`, or the bare identifier
/// after `policies/`).
pub fn policy_matches_requirement(policy: &SystemAlertPolicy, required: &str) -> bool {
    let wanted = required.trim().to_ascii_lowercase();
    if wanted.is_empty() {
        return false;
    }
    if !policy.display_name.is_empty() && policy.display_name.trim().to_ascii_lowercase() == wanted
    {
        return true;
    }
    let name = policy.name.trim().to_ascii_lowercase();
    if name == wanted {
        return true;
    }
    name.strip_prefix("policies/")
        .is_some_and(|id| !id.is_empty() && id == wanted)
}

/// One compliance gap detected for an operator-required system-defined security alert rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleFindingKind {
    /// Required rule was not found in the complete `rule.system_defined_alerts` listing.
    Missing,
    /// Rule `state` is `INACTIVE`.
    Inactive,
    /// Rule `action.alertCenterAction.alertCenterConfig.status` is `DISABLED`.
    AlertCenterDisabled,
    /// Rule `action.alertCenterAction.recipients` is empty.
    EmptyRecipients,
    /// Rule has email recipients, but none match `approved_recipients`.
    MissingApprovedRecipient,
    /// Rule had missing, unrecognized, or malformed `state`, `alertCenterConfig`, or `recipients`.
    Unreadable,
}

impl RuleFindingKind {
    pub fn is_definitive_failure(self) -> bool {
        !matches!(self, Self::Unreadable)
    }
}

/// Evaluation of one operator-required system-defined security alert rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredRuleAssessment {
    pub required_rule: String,
    pub matched_policies: Vec<String>,
    pub issues: Vec<RuleFindingKind>,
}

/// Complete evaluation of `rule.system_defined_alerts` policies against operator parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemAlertsEvaluation {
    pub outcome: Outcome,
    pub total_policies: usize,
    pub unidentifiable_policies: usize,
    pub assessments: Vec<RequiredRuleAssessment>,
    pub required_rules_unset: bool,
}

fn normalize_entries(entries: Option<&[String]>) -> Vec<String> {
    entries
        .unwrap_or_default()
        .iter()
        .map(|entry| entry.trim().to_ascii_lowercase())
        .filter(|entry| !entry.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn policy_issues_normalized(
    policy: &SystemAlertPolicy,
    normalized_approved: &[String],
) -> Vec<RuleFindingKind> {
    let mut issues = BTreeSet::new();
    if policy.state == AlertRuleState::Inactive {
        issues.insert(RuleFindingKind::Inactive);
    }
    if policy.alert_center_status == AlertCenterStatus::Disabled {
        issues.insert(RuleFindingKind::AlertCenterDisabled);
    }
    if let Some(recipients) = &policy.recipients {
        if recipients.is_empty() {
            issues.insert(RuleFindingKind::EmptyRecipients);
        } else if !normalized_approved.is_empty()
            && !recipients
                .iter()
                .any(|r| recipient_matches_approved(r, normalized_approved))
        {
            issues.insert(RuleFindingKind::MissingApprovedRecipient);
        }
    }
    let policy_has_unknown_state = matches!(policy.state, AlertRuleState::Unknown(_))
        || matches!(policy.alert_center_status, AlertCenterStatus::Unknown(_))
        || policy.recipients.is_none()
        || policy.unreadable
        || policy.is_unidentifiable();
    if policy_has_unknown_state {
        issues.insert(RuleFindingKind::Unreadable);
    }
    issues.into_iter().collect()
}

/// Evaluates compliance issues for one individual matched system-defined alert policy against
/// optional approved recipient emails or domains.
pub fn policy_issues(
    policy: &SystemAlertPolicy,
    approved_recipients: Option<&[String]>,
) -> Vec<RuleFindingKind> {
    let normalized_approved = normalize_entries(approved_recipients);
    policy_issues_normalized(policy, &normalized_approved)
}

/// Evaluates a complete `rule.system_defined_alerts` listing against operator-required alert rule
/// names and optional approved CISO / security-delegate recipient emails or domains.
///
/// - When `required_rules` is `None` or empty, returns [`Outcome::InsufficientEvidence`] rather
///   than guessing tenant rule names.
/// - When `approved_recipients` is `None` or empty, every required rule must have at least one
///   configured email recipient. When non-empty, at least one configured recipient on each
///   required rule must match an approved email or domain.
/// - Definitive failures (`Missing`, `Inactive`, `AlertCenterDisabled`, `EmptyRecipients`,
///   `MissingApprovedRecipient`) always produce [`Outcome::Failed`]; unreadable fields or
///   unidentifiable policies never pass and yield [`Outcome::InsufficientEvidence`] when no
///   definitive failure occurred.
pub fn evaluate(
    policies: &[SystemAlertPolicy],
    required_rules: Option<&[String]>,
    approved_recipients: Option<&[String]>,
) -> SystemAlertsEvaluation {
    let unidentifiable = policies.iter().filter(|p| p.is_unidentifiable()).count();
    evaluate_with_unidentifiable(
        policies,
        unidentifiable,
        required_rules,
        approved_recipients,
    )
}

/// Evaluates `policies` while also accounting for `unidentifiable_policies` whose missing or
/// malformed `setting.value` or `display_name` prevented rule-name matching (used both live and
/// during offline replay so neither a pass nor a missing-rule failure can result).
pub fn evaluate_with_unidentifiable(
    policies: &[SystemAlertPolicy],
    unidentifiable_policies: usize,
    required_rules: Option<&[String]>,
    approved_recipients: Option<&[String]>,
) -> SystemAlertsEvaluation {
    let unidentifiable_policies =
        unidentifiable_policies.max(policies.iter().filter(|p| p.is_unidentifiable()).count());
    let normalized_required = normalize_entries(required_rules);

    if normalized_required.is_empty() {
        return SystemAlertsEvaluation {
            outcome: Outcome::InsufficientEvidence,
            total_policies: policies.len(),
            unidentifiable_policies,
            assessments: Vec::new(),
            required_rules_unset: true,
        };
    }

    let normalized_approved = normalize_entries(approved_recipients);

    let mut assessments = Vec::with_capacity(normalized_required.len());
    let mut any_failed = false;
    let mut any_unreadable = unidentifiable_policies > 0;

    for required in normalized_required {
        let matched: Vec<&SystemAlertPolicy> = policies
            .iter()
            .filter(|policy| policy_matches_requirement(policy, &required))
            .collect();
        let mut issues = BTreeSet::new();
        if matched.is_empty() {
            if unidentifiable_policies > 0 {
                issues.insert(RuleFindingKind::Unreadable);
            } else {
                issues.insert(RuleFindingKind::Missing);
            }
        } else {
            for policy in &matched {
                for issue in policy_issues_normalized(policy, &normalized_approved) {
                    issues.insert(issue);
                }
            }
        }
        let issues: Vec<RuleFindingKind> = issues.into_iter().collect();
        if issues.iter().any(|kind| kind.is_definitive_failure()) {
            any_failed = true;
        } else if issues.contains(&RuleFindingKind::Unreadable) {
            any_unreadable = true;
        }
        let mut matched_policies: Vec<String> = matched
            .into_iter()
            .map(|policy| policy.name.clone())
            .collect();
        matched_policies.sort();
        matched_policies.dedup();
        assessments.push(RequiredRuleAssessment {
            required_rule: required,
            matched_policies,
            issues,
        });
    }

    let outcome = if any_failed {
        Outcome::Failed
    } else if any_unreadable {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    SystemAlertsEvaluation {
        outcome,
        total_policies: policies.len(),
        unidentifiable_policies,
        assessments,
        required_rules_unset: false,
    }
}

#[cfg(test)]
mod tests;
