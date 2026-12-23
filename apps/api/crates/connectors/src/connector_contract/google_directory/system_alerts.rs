//! Google Workspace system-defined security alert notifications rule on the connector contract
//! (`google-workspace.system-alert-notifications@1`).
//!
//! Reuses the Cloud Identity Policy API read-only scope (`POLICY_SCOPE`) with zero new OAuth
//! scopes. Each result records its operator settings (`required_alert_rules`,
//! `approved_recipients`) and judged policy inputs so offline replay reproduces the exact same
//! outcome.

use std::collections::BTreeSet;

use open_compliance_google_workspace::{
    POLICY_SCOPE,
    system_alerts::{
        self, AlertCenterStatus, AlertRuleState, RuleFindingKind, SystemAlertPolicy,
        SystemAlertsReading,
    },
};
use serde::{Deserialize, Serialize};

use super::{POLICY_SOURCE, Run, evaluated, listed, reason};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Outcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    test_settings::{Kind, Parameter, RuleParameters, Settings, State},
};

const COLLECTOR_VERSION: &str = "google-system-alerts-collector@1";

pub const SYSTEM_ALERT_NOTIFICATIONS: RuleIdentity = RuleIdentity {
    id: "google-workspace.system-alert-notifications",
    version: "google-workspace.system-alert-notifications@1",
    provider: Provider::GoogleWorkspace,
    permissions: &[POLICY_SCOPE],
    check_prefix: "google-system-alert-notifications",
    record_addressed: true,
    title: "System-defined security alert rules are active and email monitored recipients",
    statement: "Every operator-required Google Workspace system-defined security alert rule must be active, send alerts to Alert Center, and route email notifications to monitored security or CISO/delegate recipients.",
};

pub const SYSTEM_ALERT_NOTIFICATIONS_CATALOG: CatalogRule = CatalogRule {
    rule: SYSTEM_ALERT_NOTIFICATIONS,
    resource_scope: "System-defined security alert rules (rule.system_defined_alerts) of the connected Google Workspace tenant, read through the Cloud Identity Policy API.",
    how_to_fix: "In the Google Workspace Admin console under Rules, System defined rules, turn on each required security alert rule, enable Send to alert center, and add monitored security or CISO/delegate email addresses under Send email notifications. Configure Required system-defined alert rules (and optionally Approved security notification recipients) in this test's Settings section. When evidence is insufficient, reconnect Google Workspace as a super administrator with the existing read-only Cloud Identity policy scope and enable the Cloud Identity API.",
    versions: &[RuleVersion {
        version: SYSTEM_ALERT_NOTIFICATIONS.version,
        checks: "Lists Google Workspace system-defined alert rules (rule.system_defined_alerts) through the Cloud Identity Policy API using the existing cloud-identity.policies.readonly scope. Verifies that every operator-required alert rule is ACTIVE, delivers to Alert Center (alertCenterConfig.status = ENABLED), and lists monitored email notification recipients (matching operator-configured CISO or security-delegate addresses or domains when set). Provides narrow supporting configuration evidence for ISM-0123 and does not on its own prove timely human reporting of all cyber security incidents to the CISO. Lists policies up to the portable export size limit with any remaining policies counted.",
        passes_when: "The policy listing was read in full, at least one required system-defined alert rule is configured, and every required rule is ACTIVE with alertCenterConfig.status = ENABLED and at least one email recipient (matching Approved security notification recipients when configured).",
        fails_when: "Any required system-defined security alert rule is missing from the tenant listing, INACTIVE, has alertCenterConfig.status = DISABLED, has no configured email recipients, or omits every approved CISO/security recipient when an allowlist is configured.",
        insufficient_when: "The cloud-identity.policies.readonly scope was not granted, Google refused the request (for example because the consenting account is not a super administrator or the Cloud Identity API is disabled), Required system-defined alert rules is unset or empty, Google rate limited requests past retry budget, a response contained another customer's policy or truncated pagination, a required rule's fields could not be read, or the record cannot fit in one portable export even in its smallest form.",
        ..RuleVersion::BASE
    }],
};

pub const REQUIRED_ALERT_RULES: Parameter = Parameter {
    key: "required_alert_rules",
    label: "Required system-defined alert rules",
    description: "System-defined Google Workspace security alert rule display names or policy identifiers (for example Suspicious login or policies/...) that must be ACTIVE, send to Alert Center, and email monitored recipients.",
    kind: Kind::Names,
    default: None,
    valid_name: system_alerts::valid_required_rule_name,
    name_hint: "System-defined alert rule display name or policy identifier",
    ignore_case: true,
};

pub const APPROVED_RECIPIENTS: Parameter = Parameter {
    key: "approved_recipients",
    label: "Approved security notification recipients",
    description: "Optional approved CISO or security-delegate email addresses (for example ciso@example.com) or domains (for example example.com or @example.com). When set, each required rule must email at least one matching recipient; leave unset or confirm none to require any non-empty recipient list.",
    kind: Kind::Names,
    default: None,
    valid_name: system_alerts::valid_recipient_or_domain,
    name_hint: "Email address or domain (for example ciso@example.com or example.com)",
    ignore_case: true,
};

pub const SYSTEM_ALERT_NOTIFICATIONS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SYSTEM_ALERT_NOTIFICATIONS.id,
    parameters: &[REQUIRED_ALERT_RULES, APPROVED_RECIPIENTS],
};

pub const SYSTEM_ALERT_NOTIFICATIONS_JUDGE: Judge = Judge {
    rule_id: SYSTEM_ALERT_NOTIFICATIONS.id,
    rule_version: SYSTEM_ALERT_NOTIFICATIONS.version,
    judge: judge_system_alerts,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedAlertPolicy {
    name: String,
    display_name: String,
    state: AlertRuleState,
    alert_center_status: AlertCenterStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipients: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unreadable: bool,
}

impl RecordedAlertPolicy {
    fn from_policy(policy: &SystemAlertPolicy) -> Self {
        let recipients = policy.recipients.as_ref().map(|list| {
            list.iter()
                .map(|email| email.trim().to_ascii_lowercase())
                .filter(|email| !email.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        });
        Self {
            name: policy.name.clone(),
            display_name: policy.display_name.clone(),
            state: policy.state.clone(),
            alert_center_status: policy.alert_center_status.clone(),
            recipients,
            unreadable: policy.unreadable,
        }
    }

    fn to_policy(&self) -> SystemAlertPolicy {
        SystemAlertPolicy {
            name: self.name.clone(),
            setting_type: format!("settings/{}", system_alerts::SETTING),
            display_name: self.display_name.clone(),
            description: None,
            state: self.state.clone(),
            alert_center_status: self.alert_center_status.clone(),
            alert_center_severity: None,
            recipients: self.recipients.clone(),
            unreadable: self.unreadable,
        }
    }

    fn is_unidentifiable(&self) -> bool {
        self.display_name.trim().is_empty() || self.display_name.chars().any(char::is_control)
    }

    fn consistent(&self) -> bool {
        if self.name.is_empty() {
            return false;
        }
        if let Some(recipients) = &self.recipients {
            let normalized_and_sorted = recipients
                .iter()
                .all(|email| !email.is_empty() && *email == email.trim().to_ascii_lowercase())
                && recipients.windows(2).all(|pair| pair[0] < pair[1]);
            if !normalized_and_sorted {
                return false;
            }
        }
        true
    }
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SystemAlertInputs {
    read: bool,
    total_policies: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    unidentifiable_policies: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    policies: Vec<RecordedAlertPolicy>,
}

impl SystemAlertInputs {
    fn unread() -> Self {
        Self {
            read: false,
            total_policies: 0,
            unidentifiable_policies: 0,
            policies: Vec::new(),
        }
    }

    fn consistent(&self) -> bool {
        if !self.read {
            return self.total_policies == 0
                && self.unidentifiable_policies == 0
                && self.policies.is_empty();
        }
        let recorded_unidentifiable = self
            .policies
            .iter()
            .filter(|policy| policy.is_unidentifiable())
            .count();
        let Some(unmatched_unidentifiable) = self
            .unidentifiable_policies
            .checked_sub(recorded_unidentifiable)
        else {
            return false;
        };
        self.policies
            .len()
            .checked_add(unmatched_unidentifiable)
            .is_some_and(|count| count <= self.total_policies)
            && self
                .policies
                .windows(2)
                .all(|pair| pair[0].name < pair[1].name)
            && self.policies.iter().all(RecordedAlertPolicy::consistent)
    }
}

fn judge_system_alerts(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(SYSTEM_ALERT_NOTIFICATIONS_PARAMETERS.parameters)
    {
        return None;
    }
    let inputs = serde_json::from_value::<SystemAlertInputs>(judged.judged.clone())
        .ok()
        .filter(SystemAlertInputs::consistent)?;
    if !inputs.read {
        return Some(Outcome::InsufficientEvidence);
    }
    let required = listed(&judged.settings, REQUIRED_ALERT_RULES.key);
    let approved = listed(&judged.settings, APPROVED_RECIPIENTS.key);
    let policies: Vec<SystemAlertPolicy> = inputs
        .policies
        .iter()
        .map(RecordedAlertPolicy::to_policy)
        .collect();
    let evaluation = system_alerts::evaluate_with_unidentifiable(
        &policies,
        inputs.unidentifiable_policies,
        required.as_deref(),
        approved.as_deref(),
    );
    Some(evaluated(evaluation.outcome))
}

fn make_collection(run: &Run<'_>, coverage: Coverage) -> Collection {
    Collection {
        rule: SYSTEM_ALERT_NOTIFICATIONS,
        target: Target {
            id: run.customer.to_owned(),
            name: format!("Google Workspace {}", run.customer),
        },
        run: CollectionRun {
            requested_scope: vec![run.customer.to_owned()],
            window_from: None,
            as_of: run.finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at: run.started_at,
            finished_at: run.finished_at,
        },
        coverage,
    }
}

fn finding_text(kind: RuleFindingKind) -> &'static str {
    match kind {
        RuleFindingKind::Missing => "rule was not found in the tenant policy listing",
        RuleFindingKind::Inactive => "rule state is INACTIVE",
        RuleFindingKind::AlertCenterDisabled => "Alert Center delivery is DISABLED",
        RuleFindingKind::EmptyRecipients => "email recipients list is empty",
        RuleFindingKind::MissingApprovedRecipient => {
            "no configured recipient matches approved security recipients"
        }
        RuleFindingKind::Unreadable => {
            "rule state, Alert Center config, or recipients could not be read"
        }
    }
}

fn format_policy_detail(
    policy: &SystemAlertPolicy,
    matched_issues: Option<&[RuleFindingKind]>,
) -> String {
    let title = if policy.display_name.is_empty() {
        "(unnamed rule)"
    } else {
        policy.display_name.as_str()
    };
    let severity = policy
        .alert_center_severity
        .as_deref()
        .unwrap_or("unspecified");
    let recipients_text = match &policy.recipients {
        Some(list) if list.is_empty() => "none".to_owned(),
        Some(list) => list.join(", "),
        None => "unreadable".to_owned(),
    };
    let base = format!(
        "{title} ({name}, {setting_type}): state={state}, alertCenterConfig.status={ac_status}, alertCenterConfig.severity={severity}, recipients=[{recipients_text}].",
        name = policy.name,
        setting_type = policy.setting_type,
        state = policy.state.as_str(),
        ac_status = policy.alert_center_status.as_str(),
    );
    match matched_issues {
        Some(issues) if !issues.is_empty() => {
            let reasons: Vec<&str> = issues.iter().copied().map(finding_text).collect();
            format!("{base} Issues: {}.", reasons.join("; "))
        }
        _ => base,
    }
}

fn export_too_large(run: &Run<'_>, result: &CheckResult) -> CheckResult {
    let base = CheckResult::new(
        make_collection(
            run,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
        ),
        Outcome::InsufficientEvidence,
        vec![run.observation(
            "evidence-gap-export-size".to_owned(),
            "Evidence gap",
            "The check record could not fit in one portable export even after omitting every optional list, so the check could not be judged for offline replay.".to_owned(),
            "Open Compliance Google Workspace connection".to_owned(),
        )],
        format!(
            "{} in Google Workspace {} could not fit in one portable export.",
            SYSTEM_ALERT_NOTIFICATIONS.title, run.customer
        ),
    )
    .with_judged(serde_json::to_value(SystemAlertInputs::unread()).unwrap_or_default());
    let recorded = Settings::new(result.settings().to_vec());
    if recorded.conforms(SYSTEM_ALERT_NOTIFICATIONS_PARAMETERS.parameters) {
        let with_recorded = base.clone().with_settings(recorded);
        if portable::fits(run.workspace, &with_recorded) {
            return with_recorded;
        }
    }
    base.with_settings(Settings::defaults(
        SYSTEM_ALERT_NOTIFICATIONS_PARAMETERS.parameters,
    ))
}

fn within_export(
    run: &Run<'_>,
    result: CheckResult,
    required_policy_keys: &BTreeSet<String>,
) -> CheckResult {
    if portable::fits(run.workspace, &result) {
        return result;
    }
    // Keep failing required policies first, then compliant required policies, then other policies
    // (dropped first from the tail).
    let mut trimmable: Vec<usize> = Vec::new();
    for (index, fact) in result.observations().iter().enumerate() {
        if fact.key.starts_with("alert-policy-")
            && required_policy_keys.contains(&fact.key)
            && fact.label != "Required alert rule"
        {
            trimmable.push(index);
        }
    }
    for (index, fact) in result.observations().iter().enumerate() {
        if fact.key.starts_with("alert-policy-")
            && required_policy_keys.contains(&fact.key)
            && fact.label == "Required alert rule"
        {
            trimmable.push(index);
        }
    }
    for (index, fact) in result.observations().iter().enumerate() {
        if fact.key.starts_with("alert-policy-") && !required_policy_keys.contains(&fact.key) {
            trimmable.push(index);
        }
    }
    if trimmable.is_empty() {
        return export_too_large(run, &result);
    }

    let keeping = |kept: usize| {
        let dropped: BTreeSet<usize> = trimmable[kept..].iter().copied().collect();
        let mut trimmed = result.clone();
        trimmed.observations = result
            .observations()
            .iter()
            .enumerate()
            .filter(|(index, _)| !dropped.contains(index))
            .map(|(_, fact)| fact.clone())
            .collect();
        if !dropped.is_empty() {
            let omitted = dropped.len();
            let (noun, verb) = if omitted == 1 {
                ("policy", "is")
            } else {
                ("policies", "are")
            };
            trimmed.observations.push(run.observation(
                "policies-not-listed".to_owned(),
                "Not listed",
                format!(
                    "{omitted} system-defined alert {noun} {verb} counted in the summary and not listed here, so that the record fits in one export."
                ),
                "Open Compliance Google Workspace connection".to_owned(),
            ));
            trimmed
                .observations
                .sort_by(|a, b| (a.observed_at, &a.key).cmp(&(b.observed_at, &b.key)));
        }
        trimmed
    };

    let smallest = keeping(0);
    if !portable::fits(run.workspace, &smallest) {
        return export_too_large(run, &result);
    }
    let (mut fitting, mut over) = (0, trimmable.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(run.workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    if fitting == 0 {
        smallest
    } else {
        keeping(fitting)
    }
}

/// Evaluates Google Workspace system-defined security alert rules for one collection run.
pub fn system_alert_notifications_result(
    run: &Run<'_>,
    reading: &SystemAlertsReading,
    settings: &Settings,
) -> CheckResult {
    let customer = run.customer;
    let policies = match &reading.policies {
        Ok(policies) => policies,
        Err(error) => {
            let result = CheckResult::new(
                make_collection(run, Coverage::interrupted(false, reason(*error))),
                Outcome::InsufficientEvidence,
                vec![run.gap("evidence-gap-policies", &[POLICY_SCOPE], *error)],
                format!(
                    "System-defined security alert rules of Google Workspace {customer} could not be judged."
                ),
            )
            .with_judged(serde_json::to_value(SystemAlertInputs::unread()).unwrap_or_default())
            .with_settings(settings.clone());
            return within_export(run, result, &BTreeSet::new());
        }
    };

    let required = listed(settings, REQUIRED_ALERT_RULES.key);
    let approved = listed(settings, APPROVED_RECIPIENTS.key);
    let evaluation = system_alerts::evaluate(policies, required.as_deref(), approved.as_deref());

    let mut required_policy_names: BTreeSet<&str> = BTreeSet::new();
    for assessment in &evaluation.assessments {
        for name in &assessment.matched_policies {
            required_policy_names.insert(name.as_str());
        }
    }

    let mut recorded_policies: Vec<RecordedAlertPolicy> = policies
        .iter()
        .filter(|policy| required_policy_names.contains(policy.name.as_str()))
        .map(RecordedAlertPolicy::from_policy)
        .collect();
    recorded_policies.sort_by(|a, b| a.name.cmp(&b.name));
    recorded_policies.dedup_by(|a, b| a.name == b.name);
    let inputs = SystemAlertInputs {
        read: true,
        total_policies: policies.len(),
        unidentifiable_policies: evaluation.unidentifiable_policies,
        policies: recorded_policies,
    };

    let mut facts = Vec::new();
    let mut coverage = Coverage::complete();
    let mut blocking_settings: Vec<&'static str> = Vec::new();
    let any_policy_unreadable = evaluation.unidentifiable_policies > 0
        || evaluation
            .assessments
            .iter()
            .any(|assessment| assessment.issues.contains(&RuleFindingKind::Unreadable));
    if any_policy_unreadable {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }

    if evaluation.required_rules_unset {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        blocking_settings.push(REQUIRED_ALERT_RULES.key);
        let detail = match settings
            .get(REQUIRED_ALERT_RULES.key)
            .map(|setting| &setting.state)
        {
            Some(State::None) => format!(
                "{} is confirmed empty, but at least one system-defined security alert rule must be named before this check can pass. Set it on this test's Settings page.",
                REQUIRED_ALERT_RULES.label
            ),
            _ => crate::test_settings::missing_setting_detail(&REQUIRED_ALERT_RULES),
        };
        facts.push(run.observation(
            "setting-missing".to_owned(),
            "Setting not set",
            detail,
            "Open Compliance test settings".to_owned(),
        ));
        facts.push(run.observation(
            "summary".to_owned(),
            "System-defined security alert rules",
            format!(
                "Read {} system-defined alert policies for Google Workspace {customer} at {}, but no required alert rules are configured.",
                policies.len(),
                run.finished_at.to_rfc3339(),
            ),
            POLICY_SOURCE.to_owned(),
        ));
    } else {
        let total_required = evaluation.assessments.len();
        let passing_required = evaluation
            .assessments
            .iter()
            .filter(|assessment| assessment.issues.is_empty())
            .count();
        facts.push(run.observation(
            "summary".to_owned(),
            "System-defined security alert rules",
            format!(
                "Read {} system-defined alert policies for Google Workspace {customer} at {}. {passing_required} of {total_required} required alert rules are active, send to Alert Center, and email monitored recipients.",
                policies.len(),
                run.finished_at.to_rfc3339(),
            ),
            POLICY_SOURCE.to_owned(),
        ));
    }

    for (idx, assessment) in evaluation.assessments.iter().enumerate() {
        if assessment.matched_policies.is_empty() {
            if assessment.issues.contains(&RuleFindingKind::Missing) {
                facts.push(run.observation(
                    format!("missing-rule-{idx}"),
                    "Required alert rule missing",
                    format!(
                        "Required system-defined alert rule '{}' was not found in the tenant's {} policies.",
                        assessment.required_rule,
                        system_alerts::SETTING,
                    ),
                    POLICY_SOURCE.to_owned(),
                ));
            } else {
                facts.push(run.observation(
                    format!("unverified-rule-{idx}"),
                    "Required alert rule unverified",
                    format!(
                        "Required system-defined alert rule '{}' could not be verified because {} returned {} policy(ies) had an unreadable setting.value or display_name.",
                        assessment.required_rule,
                        evaluation.unidentifiable_policies,
                        system_alerts::SETTING,
                    ),
                    POLICY_SOURCE.to_owned(),
                ));
            }
        }
    }

    let mut resources = super::Failures::new(
        !any_policy_unreadable
            && evaluation
                .assessments
                .iter()
                .all(|a| !a.matched_policies.is_empty()),
    );
    let mut required_policy_keys = BTreeSet::new();
    for policy in policies {
        let key = format!("alert-policy-{}", policy.name);
        let is_required = required_policy_names.contains(policy.name.as_str());
        if is_required {
            required_policy_keys.insert(key.clone());
        }
        let issues: Option<Vec<RuleFindingKind>> = if is_required {
            Some(system_alerts::policy_issues(policy, approved.as_deref()))
        } else if policy.is_unidentifiable() {
            Some(vec![RuleFindingKind::Unreadable])
        } else {
            None
        };
        let label = match issues.as_deref() {
            Some([]) => "Required alert rule",
            Some(list) if list.iter().any(|kind| kind.is_definitive_failure()) => {
                resources.add(
                    "policies",
                    policy.name.strip_prefix("policies/").unwrap_or_default(),
                    None,
                );
                "Required alert rule non-compliant"
            }
            Some(_) if is_required => "Required alert rule unreadable",
            Some(_) => "System-defined alert rule unreadable",
            None => "System-defined alert rule",
        };
        facts.push(run.observation(
            key,
            label,
            format_policy_detail(policy, issues.as_deref()),
            format!("{POLICY_SOURCE}, {}", policy.name),
        ));
    }

    let description = if evaluation.required_rules_unset {
        format!(
            "System-defined security alert rules in Google Workspace {customer} cannot be judged until required alert rules are configured."
        )
    } else {
        format!(
            "System-defined security alert notifications across {} required rules in Google Workspace {customer}.",
            evaluation.assessments.len(),
        )
    };

    let result = CheckResult::new(
        make_collection(run, coverage),
        evaluated(evaluation.outcome),
        facts,
        description,
    )
    .with_blocking_settings(blocking_settings)
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone());

    resources.attach(
        run.workspace,
        within_export(run, result, &required_policy_keys),
    )
}

#[cfg(test)]
mod tests;
