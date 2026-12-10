//! Azure event log WORM immutability, management lock, and purge-RBAC protection test
//! (`azure-event-log-immutability-and-access-protection`, `ISM-1815`, IAN-504).
//!
//! Verifies that:
//! 1. Referenced and operator-listed (`additional_log_resource_ids`) event log Storage Accounts
//!    enforce `Locked` container WORM immutability (`immutabilityPolicies/default`) with
//!    `allowProtectedAppendWrites = true` (or `allowProtectedAppendWritesAll = true`) and
//!    retention meeting `min_retention_days`.
//! 2. Referenced and operator-listed Log Analytics workspaces enforce `retentionInDays` meeting
//!    `min_retention_days` and keep `immediatePurgeDataOn30Days` disabled.
//! 3. Each in-scope log Storage Account and Log Analytics workspace is protected by a
//!    `CanNotDelete` or `ReadOnly` management lock (`Microsoft.Authorization/locks`) at
//!    subscription, resource group, or resource scope.
//! 4. Only principals in `approved_log_admin_principals` hold direct, inherited, or Entra
//!    group-resolved RBAC permissions that can purge logs, delete workspaces/storage/containers/
//!    immutability policies, remove management locks, or delete/modify diagnostic settings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    Evaluation,
    essential_eight::{
        CollapsedEntraGroupGap, TenantGroupReadError, checked_inc, describe_entra_group_error,
        is_non_empty_lowercase, normalize, strictly_sorted_unique, to_judged_value,
    },
    properties, rule, version,
};
use crate::{
    azure::{
        collect::{Snapshot, normalize_arm_id, resource_name},
        collect_immutability::{
            ADDITIONAL_LOG_RESOURCE_IDS_KEY, LogRoleAccess, assignment_scope_targets,
            classify_log_role, container_arm_id, container_is_system, valid_log_resource_id,
        },
        groups::{GroupMemberKind, GroupResolutionError},
        source::SourceError,
        valid_guid,
    },
    connector_contract::{
        Outcome, RuleIdentity,
        catalog::CatalogRule,
        portable::{Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings, State,
    },
};

const DIAGNOSTIC_SETTINGS_READ: &str = "Microsoft.Insights/DiagnosticSettings/Read";
const MONITOR_DCR_READ: &str = "Microsoft.Insights/dataCollectionRules/read";
const STORAGE_READ: &str = "Microsoft.Storage/storageAccounts/read";
const STORAGE_CONTAINERS_READ: &str =
    "Microsoft.Storage/storageAccounts/blobServices/containers/read";
const STORAGE_IMMUTABILITY_READ: &str =
    "Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/read";
const LOG_ANALYTICS_WORKSPACES_READ: &str = "Microsoft.OperationalInsights/workspaces/read";
const LOCKS_READ: &str = "Microsoft.Authorization/locks/read";
const ROLE_ASSIGNMENTS_READ: &str = "Microsoft.Authorization/roleAssignments/read";
const ROLE_DEFINITIONS_READ: &str = "Microsoft.Authorization/roleDefinitions/read";

pub const RULE: RuleIdentity = rule(
    "azure-event-log-immutability-and-access-protection",
    "azure-event-log-immutability-and-access-protection@1",
    &[
        DIAGNOSTIC_SETTINGS_READ,
        MONITOR_DCR_READ,
        STORAGE_READ,
        STORAGE_CONTAINERS_READ,
        STORAGE_IMMUTABILITY_READ,
        LOG_ANALYTICS_WORKSPACES_READ,
        LOCKS_READ,
        ROLE_ASSIGNMENTS_READ,
        ROLE_DEFINITIONS_READ,
    ],
    "Event log immutability and access protection",
    "Azure event log storage containers enforce locked WORM immutability and Log Analytics workspaces restrict deletion and purge.",
);

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Subscription diagnostic settings, Data Collection Rule log destinations, referenced and operator-listed event log Storage Accounts and blob container immutability policies, Log Analytics workspaces, management locks, and direct or inherited RBAC assignments in each configured subscription.",
    how_to_fix: "Lock time-based WORM immutability (state Locked) with allowProtectedAppendWrites (or allowProtectedAppendWritesAll) enabled and compliant retention on every event log blob container, set Log Analytics workspace retentionInDays to at least the required minimum with immediatePurgeDataOn30Days disabled, apply a CanNotDelete or ReadOnly management lock covering every log storage account and Log Analytics workspace, and restrict Data Purger, Log Analytics Contributor, Monitoring Contributor, Contributor, Owner, User Access Administrator, Storage Account Contributor, Storage Blob Data Owner/Contributor, and custom log-purge/delete RBAC roles to Approved log admin principals. Configure Minimum event log retention (min_retention_days), Approved log admin principals (approved_log_admin_principals), and any optional Additional event log resource IDs (additional_log_resource_ids) on this test's Settings page.",
    versions: &[version(
        RULE,
        "Checks that Azure event log stores enforce locked retention, deletion locks, and approved log admins. Discovers event log Storage Accounts and Log Analytics workspaces from subscription diagnostic settings, Azure Monitor Data Collection Rules, and optional Additional event log resource IDs (additional_log_resource_ids). Checks that each log Storage Account blob container enforces a Locked WORM immutability policy (immutabilityPolicies/default) with allowProtectedAppendWrites or allowProtectedAppendWritesAll enabled and retention meeting Minimum event log retention (min_retention_days), that each Log Analytics workspace meets min_retention_days with immediatePurgeDataOn30Days disabled, that a CanNotDelete or ReadOnly management lock covers every log resource, and that only Approved log admin principals (approved_log_admin_principals) — including transitive Microsoft Entra ID group members when Entra ID is connected — hold purge, delete, lock-modification, or diagnostic-setting modification RBAC roles (ISM-1815). Records settings and judged inputs for offline replay.",
        "At least one in-subscription event log Storage Account or Log Analytics workspace is verified, every log container enforces Locked WORM immutability with protected append writes and retention at or above min_retention_days, every Log Analytics workspace meets min_retention_days without immediatePurgeDataOn30Days, every log resource is covered by a CanNotDelete or ReadOnly management lock, and only approved_log_admin_principals hold privileged purge/delete/modify RBAC roles with zero unexpanded groups.",
        "Any log blob container has an Unlocked or absent immutability policy, lacks allowProtectedAppendWrites/allowProtectedAppendWritesAll, or has retention below min_retention_days; any Log Analytics workspace enables immediatePurgeDataOn30Days or has retention below min_retention_days; any log resource lacks a CanNotDelete or ReadOnly management lock; or any unapproved principal holds purge, delete, lock, or diagnostic-setting modification RBAC privileges.",
        "Either min_retention_days or approved_log_admin_principals is unset on this test's Settings page, no active diagnostic settings or log resources are configured in the subscription, a diagnostic setting or DCR points to a cross-subscription destination, an unexpanded Entra ID group or ForeignGroup holds a privileged log role, a custom role definition could not be resolved, or any ARM listing or read failed (403, 401, 429 beyond retry budget, or incomplete nextLink pagination).",
    )],
};

pub const MIN_RETENTION_DAYS: Parameter = Parameter {
    key: "min_retention_days",
    label: "Minimum event log retention",
    description: "Minimum retention period in days required for event log blob container WORM immutability policies and Log Analytics workspaces.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "Positive whole number of days (1 to 65535)",
    ignore_case: false,
};

pub const APPROVED_LOG_ADMIN_PRINCIPALS: Parameter = Parameter {
    key: "approved_log_admin_principals",
    label: "Approved log admin principals",
    description: "Microsoft Entra object IDs (GUIDs) of principals permitted to hold purge, delete, lock-management, or diagnostic-setting modification RBAC roles over event log resources.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_guid,
    name_hint: "Microsoft Entra object ID (GUID)",
    ignore_case: true,
};

pub const ADDITIONAL_LOG_RESOURCE_IDS: Parameter = Parameter {
    key: ADDITIONAL_LOG_RESOURCE_IDS_KEY,
    label: "Additional event log resource IDs",
    description: "Optional ARM resource IDs of Storage Accounts or Log Analytics workspaces receiving event logs outside subscription diagnostic settings (for example Microsoft Entra ID diagnostic archives).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_log_resource_id,
    name_hint: "ARM resource ID of a Storage Account or Log Analytics workspace",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MIN_RETENTION_DAYS,
        APPROVED_LOG_ADMIN_PRINCIPALS,
        ADDITIONAL_LOG_RESOURCE_IDS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: RULE.id,
    key: MIN_RETENTION_DAYS.key,
    input: ParameterInput {
        control: Control::Days,
        bounds: Some(Bounds {
            min: 1,
            max: Some(MAX_DAYS as u32),
        }),
        options: &[],
    },
}];

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_event_log_immutability,
};

/// True when `approved_log_admin_principals` is set to either an operator list or `State::None`
/// (zero approved principals), activating Microsoft Entra ID group resolution during collection.
pub(crate) fn approved_log_admins_configured(settings: &Settings) -> bool {
    settings
        .get(APPROVED_LOG_ADMIN_PRINCIPALS.key)
        .is_some_and(|setting| !matches!(setting.state, State::Unset))
}

fn non_empty_str(value: &Value) -> Option<&str> {
    value.as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn safe_key_fragment(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect()
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EventLogImmutabilityInputs {
    log_resources_present: bool,
    has_unconditional_failure: bool,
    has_unconditional_undecided: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_observed_retention_days: Option<u32>,
    any_missing_retention_days: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    privileged_principals: Vec<String>,
    has_unidentified_direct_principal: bool,
    has_unresolved_rbac: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum EventLogImmutabilityJudged {
    Unreadable,
    Evaluated(EventLogImmutabilityInputs),
}

impl EventLogImmutabilityInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        if !self.log_resources_present {
            return !self.has_unconditional_failure
                && self.min_observed_retention_days.is_none()
                && !self.any_missing_retention_days
                && self.privileged_principals.is_empty()
                && !self.has_unidentified_direct_principal
                && !self.has_unresolved_rbac;
        }
        let has_retention_or_blocker = self.min_observed_retention_days.is_some()
            || self.any_missing_retention_days
            || self.has_unconditional_failure
            || self.has_unconditional_undecided;
        if !has_retention_or_blocker {
            return false;
        }
        let principals_valid = strictly_sorted_unique(&self.privileged_principals)
            && self
                .privileged_principals
                .iter()
                .all(|id| is_non_empty_lowercase(id));
        if !principals_valid {
            return false;
        }
        if settings.names(APPROVED_LOG_ADMIN_PRINCIPALS.key).is_none() {
            return self.privileged_principals.is_empty()
                && !self.has_unidentified_direct_principal
                && !self.has_unresolved_rbac;
        }
        true
    }
}

fn judge_event_log_immutability(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let payload =
        serde_json::from_value::<EventLogImmutabilityJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        EventLogImmutabilityJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        EventLogImmutabilityJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent(&judged.settings) {
        return None;
    }
    if !inputs.log_resources_present {
        return Some(Outcome::InsufficientEvidence);
    }

    let mut failed = inputs.has_unconditional_failure;
    let mut undecided = inputs.has_unconditional_undecided;

    match judged.settings.days(MIN_RETENTION_DAYS.key) {
        Some(min_days) => {
            if inputs
                .min_observed_retention_days
                .is_some_and(|days| days < u32::from(min_days))
            {
                failed = true;
            }
            if inputs.any_missing_retention_days {
                undecided = true;
            }
        }
        None => undecided = true,
    }

    match judged.settings.names(APPROVED_LOG_ADMIN_PRINCIPALS.key) {
        Some(approved) => {
            let approved: HashSet<String> = approved.into_iter().map(|p| normalize(&p)).collect();
            if inputs.has_unidentified_direct_principal
                || inputs
                    .privileged_principals
                    .iter()
                    .any(|pid| !approved.contains(pid))
            {
                failed = true;
            }
            if inputs.has_unresolved_rbac {
                undecided = true;
            }
        }
        None => undecided = true,
    }

    if failed {
        Some(Outcome::Failed)
    } else if undecided {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

/// Settings and judged payload for a subscription refused before any resource listing ran.
pub(super) fn unreadable_replay(settings: &Settings) -> (Settings, Value) {
    (
        settings.clone(),
        to_judged_value(&EventLogImmutabilityJudged::Unreadable),
    )
}

#[derive(Clone, Debug)]
struct ProtectiveLock {
    name: String,
    level: String,
    scope: String,
}

fn parse_protective_locks(locks: &[Value]) -> Vec<ProtectiveLock> {
    let mut out = Vec::new();
    for lock in locks {
        let Some(level_raw) = non_empty_str(&properties(lock)["level"]) else {
            continue;
        };
        let level = if level_raw.eq_ignore_ascii_case("CanNotDelete") {
            "CanNotDelete"
        } else if level_raw.eq_ignore_ascii_case("ReadOnly") {
            "ReadOnly"
        } else {
            continue;
        };
        let Some(id_raw) = non_empty_str(&lock["id"]) else {
            continue;
        };
        let id_norm = normalize_arm_id(id_raw);
        let Some((scope_prefix, _)) =
            id_norm.split_once("/providers/microsoft.authorization/locks/")
        else {
            continue;
        };
        let scope = scope_prefix.trim_end_matches('/');
        if !scope.starts_with("/subscriptions/") {
            continue;
        }
        let name = non_empty_str(&lock["name"])
            .unwrap_or("unnamed-lock")
            .to_owned();
        out.push(ProtectiveLock {
            name,
            level: level.to_owned(),
            scope: scope.to_owned(),
        });
    }
    out
}

fn locks_covering<'a>(
    locks: &'a [ProtectiveLock],
    resource_id_norm: &str,
) -> Vec<&'a ProtectiveLock> {
    locks
        .iter()
        .filter(|lock| {
            resource_id_norm == lock.scope
                || resource_id_norm.starts_with(&format!("{}/", lock.scope))
        })
        .collect()
}

fn format_locks(locks: &[&ProtectiveLock]) -> String {
    locks
        .iter()
        .map(|lock| format!("{} ({}, scope {})", lock.name, lock.level, lock.scope))
        .collect::<Vec<_>>()
        .join("; ")
}

fn describe_account_versioned_immutability(account: &Value) -> String {
    let iswv = &properties(account)["immutableStorageWithVersioning"];
    match iswv["enabled"].as_bool() {
        Some(true) => {
            let policy = &iswv["immutabilityPolicy"];
            if policy.is_object() {
                let state = non_empty_str(&policy["state"]).unwrap_or("not reported");
                let days = policy["immutabilityPeriodSinceCreationInDays"]
                    .as_i64()
                    .map_or_else(|| "not reported".to_owned(), |d| format!("{d}d"));
                format!(
                    "immutableStorageWithVersioning=enabled (account policy state={state}, period={days})"
                )
            } else {
                "immutableStorageWithVersioning=enabled".to_owned()
            }
        }
        Some(false) => "immutableStorageWithVersioning=disabled".to_owned(),
        None => "immutableStorageWithVersioning=not set".to_owned(),
    }
}

fn record_min_retention(slot: &mut Option<u32>, days: u32) {
    *slot = Some(slot.map_or(days, |current| current.min(days)));
}

fn is_inactive_policy_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("Deleted") || state.eq_ignore_ascii_case("Disabled")
}

#[derive(Clone, Copy)]
struct ContainerPolicyContext<'a> {
    sa_display: &'a str,
    sa_iswv_desc: &'a str,
    container_name: &'a str,
    container_display_id: &'a str,
    lock_summary: &'a str,
    obs_key: &'a str,
    min_retention: Option<u16>,
}

struct PolicyEvalState {
    has_unconditional_failure: bool,
    has_unconditional_undecided: bool,
    min_observed_retention_days: Option<u32>,
    any_missing_retention_days: bool,
    failing_rows: Vec<(String, String, String)>,
    undecided_rows: Vec<(String, String, String)>,
    passing_rows: Vec<(String, String, String)>,
}

fn evaluate_immutability_policy_props(
    eval: &mut Evaluation,
    state: &mut PolicyEvalState,
    ctx: ContainerPolicyContext<'_>,
    policy_props: &Value,
    has_immutability_policy_flag: Option<bool>,
) {
    let state_raw = non_empty_str(&policy_props["state"]);
    let period_opt = policy_props["immutabilityPeriodSinceCreationInDays"]
        .as_i64()
        .and_then(|days| u32::try_from(days).ok());
    let allow_append = policy_props["allowProtectedAppendWrites"].as_bool();
    let allow_append_all = policy_props["allowProtectedAppendWritesAll"].as_bool();
    let append_ok = allow_append == Some(true) || allow_append_all == Some(true);

    let policy_summary = format!(
        "state={}, immutabilityPeriodSinceCreationInDays={}, allowProtectedAppendWrites={}, allowProtectedAppendWritesAll={}",
        state_raw.unwrap_or("not reported"),
        period_opt.map_or_else(|| "not reported".to_owned(), |d| d.to_string()),
        allow_append.map_or("not set", |b| if b { "true" } else { "false" }),
        allow_append_all.map_or("not set", |b| if b { "true" } else { "false" }),
    );

    match state_raw {
        Some(st) if st.eq_ignore_ascii_case("Locked") => {
            let mut failed_here = false;
            let mut reasons = Vec::new();
            if !append_ok {
                state.has_unconditional_failure = true;
                failed_here = true;
                reasons.push(
                    "neither allowProtectedAppendWrites nor allowProtectedAppendWritesAll is true"
                        .to_owned(),
                );
            }
            match period_opt {
                Some(days) => {
                    record_min_retention(&mut state.min_observed_retention_days, days);
                    if let Some(min_days) = ctx.min_retention
                        && days < u32::from(min_days)
                    {
                        failed_here = true;
                        reasons.push(format!(
                            "retention {days} days is below the configured minimum of {min_days} days"
                        ));
                    }
                }
                None => {
                    state.any_missing_retention_days = true;
                    if ctx.min_retention.is_some() {
                        eval.undecided();
                        state.undecided_rows.push((
                            format!("{}-retention", ctx.obs_key),
                            "Log container immutability".to_owned(),
                            format!(
                                "{} ({}, {}): {policy_summary}; immutabilityPeriodSinceCreationInDays was omitted or invalid. Locks: {}.",
                                ctx.container_name,
                                ctx.container_display_id,
                                ctx.sa_iswv_desc,
                                ctx.lock_summary,
                            ),
                        ));
                    }
                }
            }
            if failed_here {
                eval.fail();
                state.failing_rows.push((
                    ctx.obs_key.to_owned(),
                    "Log container WORM non-compliant".to_owned(),
                    format!(
                        "{} ({}, {}): {policy_summary} — {}. Locks: {}.",
                        ctx.container_name,
                        ctx.container_display_id,
                        ctx.sa_iswv_desc,
                        reasons.join("; "),
                        ctx.lock_summary,
                    ),
                ));
            } else if period_opt.is_some() {
                state.passing_rows.push((
                    ctx.obs_key.to_owned(),
                    "Log container WORM immutability".to_owned(),
                    format!(
                        "{} ({}, {}): {policy_summary}. Locks: {}.",
                        ctx.container_name,
                        ctx.container_display_id,
                        ctx.sa_iswv_desc,
                        ctx.lock_summary,
                    ),
                ));
            }
        }
        Some(st) if st.eq_ignore_ascii_case("Unlocked") => {
            state.has_unconditional_failure = true;
            eval.fail();
            state.failing_rows.push((
                ctx.obs_key.to_owned(),
                "Unlocked log container immutability".to_owned(),
                format!(
                    "{} ({}, {}): {policy_summary} — immutability policy is Unlocked and can be shortened or deleted. Locks: {}.",
                    ctx.container_name,
                    ctx.container_display_id,
                    ctx.sa_iswv_desc,
                    ctx.lock_summary,
                ),
            ));
        }
        Some(st) if is_inactive_policy_state(st) => {
            state.has_unconditional_failure = true;
            eval.fail();
            state.failing_rows.push((
                ctx.obs_key.to_owned(),
                "Missing log container immutability".to_owned(),
                format!(
                    "{} ({}, {}): {policy_summary} — time-based WORM immutability policy is {st} and not active (storage account {}). Locks: {}.",
                    ctx.container_name,
                    ctx.container_display_id,
                    ctx.sa_iswv_desc,
                    ctx.sa_display,
                    ctx.lock_summary,
                ),
            ));
        }
        None if has_immutability_policy_flag == Some(false) => {
            state.has_unconditional_failure = true;
            eval.fail();
            state.failing_rows.push((
                ctx.obs_key.to_owned(),
                "Missing log container immutability".to_owned(),
                format!(
                    "{} ({}, {}): no time-based WORM immutability policy is configured on this container (storage account {}). Locks: {}.",
                    ctx.container_name,
                    ctx.container_display_id,
                    ctx.sa_iswv_desc,
                    ctx.sa_display,
                    ctx.lock_summary,
                ),
            ));
        }
        other => {
            state.has_unconditional_undecided = true;
            eval.undecided();
            state.undecided_rows.push((
                ctx.obs_key.to_owned(),
                "Log container immutability".to_owned(),
                format!(
                    "{} ({}, {}): immutability policy state '{}' was omitted or unrecognised ({policy_summary}). Locks: {}.",
                    ctx.container_name,
                    ctx.container_display_id,
                    ctx.sa_iswv_desc,
                    other.unwrap_or("not reported"),
                    ctx.lock_summary,
                ),
            ));
        }
    }
}

pub(super) fn evaluate(
    snapshot: &Snapshot,
    settings: &Settings,
    _as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    let data = &snapshot.event_log_immutability;

    let mut state = PolicyEvalState {
        has_unconditional_failure: false,
        has_unconditional_undecided: false,
        min_observed_retention_days: None,
        any_missing_retention_days: false,
        failing_rows: Vec::new(),
        undecided_rows: Vec::new(),
        passing_rows: Vec::new(),
    };

    // 1. Discovery-phase ARM gaps, cross-subscription destinations, and malformed resource IDs.
    if snapshot.diagnostic_settings.gap.is_some() {
        eval.gap(
            &snapshot.diagnostic_settings,
            "subscription diagnostic settings",
        );
        state.has_unconditional_undecided = true;
        eval.undecided();
    }
    if snapshot.data_collection_rules.gap.is_some() {
        eval.gap(&snapshot.data_collection_rules, "Data Collection Rules");
        state.has_unconditional_undecided = true;
        eval.undecided();
    }
    let ref_dcr_errors: BTreeMap<&String, SourceError> = snapshot
        .referenced_dcrs
        .iter()
        .filter_map(|(id, res)| res.as_ref().err().map(|err| (id, *err)))
        .collect();
    for (idx, (dcr_id, err)) in ref_dcr_errors.into_iter().enumerate() {
        state.has_unconditional_undecided = true;
        eval.note_gap(data.has_in_sub_log_resources(), err.reason());
        eval.undecided();
        state.undecided_rows.push((
            format!("gap-referenced-dcr-{idx}"),
            "Referenced DCR not read".to_owned(),
            format!(
                "Referenced Data Collection Rule {dcr_id} could not be read to inspect its log destinations: {}.",
                err.describe()
            ),
        ));
    }

    for (idx, dest) in data.cross_subscription_destinations.iter().enumerate() {
        state.has_unconditional_undecided = true;
        eval.undecided();
        state.undecided_rows.push((
            format!("cross-sub-dest-{idx}-{}", safe_key_fragment(&dest.resource_id)),
            "Cross-subscription log destination".to_owned(),
            format!(
                "{} sends logs to cross-subscription destination {}; immutability, management locks, and RBAC cannot be verified from subscription {}.",
                dest.source, dest.display_id, snapshot.subscription.id
            ),
        ));
    }

    for (idx, dest) in data.malformed_destinations.iter().enumerate() {
        state.has_unconditional_undecided = true;
        eval.undecided();
        state.undecided_rows.push((
            format!("malformed-dest-{idx}"),
            "Unrecognised log destination".to_owned(),
            format!(
                "{} references malformed log destination resource ID '{}'.",
                dest.source, dest.display_id
            ),
        ));
    }

    if !data.has_in_sub_log_resources() {
        eval.undecided();
        if data.cross_subscription_destinations.is_empty()
            && data.malformed_destinations.is_empty()
            && snapshot.diagnostic_settings.gap.is_none()
            && snapshot.data_collection_rules.gap.is_none()
            && state.undecided_rows.is_empty()
        {
            eval.fact(
                "no-log-resources".to_owned(),
                "Event log destinations",
                "No active subscription diagnostic settings, Data Collection Rule log destinations, or in-subscription additional_log_resource_ids were found to verify event log immutability and access protection.".to_owned(),
            );
        }
        for (key, label, detail) in state.undecided_rows {
            eval.trimmable_fact(key, &label, detail);
        }
        eval.judged = Some(to_judged_value(&EventLogImmutabilityJudged::Evaluated(
            EventLogImmutabilityInputs {
                log_resources_present: false,
                has_unconditional_failure: false,
                has_unconditional_undecided: state.has_unconditional_undecided,
                min_observed_retention_days: None,
                any_missing_retention_days: false,
                privileged_principals: Vec::new(),
                has_unidentified_direct_principal: false,
                has_unresolved_rbac: false,
            },
        )));
        return eval;
    }

    let min_retention = settings.days(MIN_RETENTION_DAYS.key);
    let approved_admins = settings.names(APPROVED_LOG_ADMIN_PRINCIPALS.key);

    // 2. Management locks.
    if data.locks.gap.is_some() {
        eval.gap(&data.locks, "management locks");
        state.has_unconditional_undecided = true;
        eval.undecided();
    }
    let protective_locks = parse_protective_locks(&data.locks.items);

    // 3. In-scope event log Storage Accounts and WORM container immutability policies.
    if !data.in_sub_storage_ids.is_empty() {
        if snapshot.storage_accounts.gap.is_some() {
            eval.gap(&snapshot.storage_accounts, "storage accounts");
            state.has_unconditional_undecided = true;
            eval.undecided();
        }
        let storage_by_id: HashMap<String, &Value> = snapshot
            .storage_accounts
            .items
            .iter()
            .filter_map(|account| {
                let raw_id = non_empty_str(&account["id"])?;
                Some((normalize_arm_id(raw_id), account))
            })
            .collect();

        for (sa_idx, (sa_norm, sa_display)) in data.in_sub_storage_ids.iter().enumerate() {
            let Some(account) = storage_by_id.get(sa_norm) else {
                state.has_unconditional_undecided = true;
                eval.undecided();
                state.undecided_rows.push((
                    format!("missing-storage-{sa_idx}"),
                    "Log storage account not found".to_owned(),
                    format!(
                        "Referenced log storage account {sa_display} was not returned in subscription {}'s storage account listing.",
                        snapshot.subscription.id
                    ),
                ));
                continue;
            };

            let sa_name = resource_name(account);
            let sa_iswv_desc = describe_account_versioned_immutability(account);
            let sa_locks = locks_covering(&protective_locks, sa_norm);
            let lock_summary = if !sa_locks.is_empty() {
                format_locks(&sa_locks)
            } else if data.locks.gap.is_some() {
                state.has_unconditional_undecided = true;
                eval.undecided();
                "incomplete management lock listing".to_owned()
            } else {
                state.has_unconditional_failure = true;
                eval.fail();
                state.failing_rows.push((
                    format!("missing-lock-sa-{sa_idx}-{}", safe_key_fragment(&sa_name)),
                    "Missing management lock".to_owned(),
                    format!(
                        "Log storage account {sa_name} ({sa_display}, {sa_iswv_desc}) has no CanNotDelete or ReadOnly management lock at subscription, resource group, or resource scope."
                    ),
                ));
                "none".to_owned()
            };

            let Some(sc) = data.storage_containers.get(sa_norm) else {
                state.has_unconditional_undecided = true;
                eval.undecided();
                state.undecided_rows.push((
                    format!("missing-containers-data-{sa_idx}"),
                    "Not read".to_owned(),
                    format!(
                        "Blob containers for log storage account {sa_name} ({sa_display}) were not collected."
                    ),
                ));
                continue;
            };

            if let Some(err) = sc.containers.gap {
                state.has_unconditional_undecided = true;
                eval.note_gap(!sc.containers.items.is_empty(), err.reason());
                eval.undecided();
                state.undecided_rows.push((
                    format!("gap-containers-{sa_idx}-{}", safe_key_fragment(&sa_name)),
                    "Not read".to_owned(),
                    format!(
                        "Blob containers of log storage account {sa_name} ({sa_display}) could not be read in full: {}.",
                        err.describe()
                    ),
                ));
            }

            let allowed_dcr_containers = data.dcr_only_storage_containers.get(sa_norm);
            let mut matched_containers: Vec<&Value> = Vec::new();
            let mut seen_names: BTreeSet<String> = BTreeSet::new();
            for container in &sc.containers.items {
                let cname = non_empty_str(&container["name"]).unwrap_or_default();
                if container_is_system(cname) {
                    continue;
                }
                let cname_lower = cname.to_ascii_lowercase();
                if let Some(allowed) = allowed_dcr_containers
                    && !allowed.contains(&cname_lower)
                {
                    continue;
                }
                seen_names.insert(cname_lower);
                matched_containers.push(container);
            }

            if let Some(allowed) = allowed_dcr_containers
                && sc.containers.gap.is_none()
            {
                for expected_name in allowed {
                    if !seen_names.contains(expected_name) {
                        state.has_unconditional_undecided = true;
                        eval.undecided();
                        state.undecided_rows.push((
                            format!(
                                "missing-dcr-container-{sa_idx}-{}",
                                safe_key_fragment(expected_name)
                            ),
                            "Log container not found".to_owned(),
                            format!(
                                "DCR-referenced log container {expected_name} was not found in storage account {sa_name} ({sa_display})."
                            ),
                        ));
                    }
                }
            }

            if matched_containers.is_empty() {
                if sc.containers.gap.is_none() && allowed_dcr_containers.is_none() {
                    state.has_unconditional_undecided = true;
                    eval.undecided();
                    state.undecided_rows.push((
                        format!("no-containers-{sa_idx}-{}", safe_key_fragment(&sa_name)),
                        "No log containers".to_owned(),
                        format!(
                            "Log storage account {sa_name} ({sa_display}, {sa_iswv_desc}) has no non-system blob containers to verify locked WORM immutability. Locks: {lock_summary}."
                        ),
                    ));
                }
                continue;
            }

            let account_iswv_enabled = properties(account)["immutableStorageWithVersioning"]["enabled"]
                == Value::Bool(true);
            let account_iswv_policy =
                &properties(account)["immutableStorageWithVersioning"]["immutabilityPolicy"];

            for (c_idx, container) in matched_containers.iter().enumerate() {
                let cname = non_empty_str(&container["name"]).unwrap_or("unnamed-container");
                let c_props = properties(container);
                let has_policy_flag = c_props["hasImmutabilityPolicy"].as_bool();
                let container_versioning_enabled =
                    c_props["immutableStorageWithVersioning"]["enabled"] == Value::Bool(true);

                let (cid_display, cid_key) =
                    match container_arm_id(&sc.storage_account_id, container) {
                        Some(cid) => {
                            let norm = normalize_arm_id(&cid);
                            (cid, norm)
                        }
                        None => (
                            format!("{sa_display}/blobServices/default/containers/{cname}"),
                            format!(
                                "{sa_norm}/blobservices/default/containers/{}",
                                cname.to_ascii_lowercase()
                            ),
                        ),
                    };
                let obs_key = format!(
                    "container-{sa_idx}-{c_idx}-{}-{}",
                    safe_key_fragment(&sa_name),
                    safe_key_fragment(cname)
                );
                let ctx = ContainerPolicyContext {
                    sa_display,
                    sa_iswv_desc: &sa_iswv_desc,
                    container_name: cname,
                    container_display_id: &cid_display,
                    lock_summary: &lock_summary,
                    obs_key: &obs_key,
                    min_retention,
                };

                match sc.immutability_policies.get(&cid_key) {
                    Some(Ok(policy_val)) => {
                        let p_props = properties(policy_val);
                        let p_state = non_empty_str(&p_props["state"]);
                        let policy_inactive = p_state.is_none_or(is_inactive_policy_state);
                        if policy_inactive
                            && has_policy_flag == Some(false)
                            && container_versioning_enabled
                            && account_iswv_enabled
                            && account_iswv_policy.is_object()
                        {
                            evaluate_immutability_policy_props(
                                &mut eval,
                                &mut state,
                                ctx,
                                account_iswv_policy,
                                Some(true),
                            );
                        } else {
                            evaluate_immutability_policy_props(
                                &mut eval,
                                &mut state,
                                ctx,
                                p_props,
                                has_policy_flag,
                            );
                        }
                    }
                    Some(Err(SourceError::NotFound)) => {
                        if has_policy_flag == Some(false) {
                            if container_versioning_enabled
                                && account_iswv_enabled
                                && account_iswv_policy.is_object()
                            {
                                evaluate_immutability_policy_props(
                                    &mut eval,
                                    &mut state,
                                    ctx,
                                    account_iswv_policy,
                                    Some(true),
                                );
                            } else {
                                state.has_unconditional_failure = true;
                                eval.fail();
                                state.failing_rows.push((
                                    obs_key,
                                    "Missing log container immutability".to_owned(),
                                    format!(
                                        "{cname} ({cid_display}, {sa_iswv_desc}): no time-based WORM immutability policy is configured (hasImmutabilityPolicy=false). Locks: {lock_summary}."
                                    ),
                                ));
                            }
                        } else {
                            state.has_unconditional_undecided = true;
                            eval.note_gap(true, SourceError::NotFound.reason());
                            eval.undecided();
                            state.undecided_rows.push((
                                obs_key,
                                "Not read".to_owned(),
                                format!(
                                    "Immutability policy for container {cname} ({cid_display}) could not be read: {}.",
                                    SourceError::NotFound.describe()
                                ),
                            ));
                        }
                    }
                    Some(Err(err)) => {
                        state.has_unconditional_undecided = true;
                        eval.note_gap(true, err.reason());
                        eval.undecided();
                        state.undecided_rows.push((
                            obs_key,
                            "Not read".to_owned(),
                            format!(
                                "Immutability policy for container {cname} ({cid_display}) could not be read: {}.",
                                err.describe()
                            ),
                        ));
                    }
                    None => {
                        state.has_unconditional_undecided = true;
                        eval.note_gap(true, SourceError::Unavailable.reason());
                        eval.undecided();
                        state.undecided_rows.push((
                            obs_key,
                            "Not read".to_owned(),
                            format!(
                                "Immutability policy for container {cname} ({cid_display}) was not collected."
                            ),
                        ));
                    }
                }
            }
        }
    }

    // 4. In-scope Log Analytics workspaces.
    if !data.in_sub_workspace_ids.is_empty() {
        if data.workspaces.gap.is_some() {
            eval.gap(&data.workspaces, "Log Analytics workspaces");
            state.has_unconditional_undecided = true;
            eval.undecided();
        }
        let workspaces_by_id: HashMap<String, &Value> = data
            .workspaces
            .items
            .iter()
            .filter_map(|ws| {
                let raw_id = non_empty_str(&ws["id"])?;
                Some((normalize_arm_id(raw_id), ws))
            })
            .collect();

        for (ws_idx, (ws_norm, ws_display)) in data.in_sub_workspace_ids.iter().enumerate() {
            let Some(ws) = workspaces_by_id.get(ws_norm) else {
                state.has_unconditional_undecided = true;
                eval.undecided();
                state.undecided_rows.push((
                    format!("missing-workspace-{ws_idx}"),
                    "Log Analytics workspace not found".to_owned(),
                    format!(
                        "Referenced Log Analytics workspace {ws_display} was not returned in subscription {}'s workspace listing.",
                        snapshot.subscription.id
                    ),
                ));
                continue;
            };

            let ws_name = resource_name(ws);
            let props = properties(ws);
            let retention_opt = props["retentionInDays"]
                .as_i64()
                .and_then(|days| u32::try_from(days).ok());
            let immediate_purge = props["features"]["immediatePurgeDataOn30Days"]
                .as_bool()
                .or_else(|| props["immediatePurgeDataOn30Days"].as_bool())
                .unwrap_or(false);

            if let Some(days) = retention_opt {
                record_min_retention(&mut state.min_observed_retention_days, days);
            } else {
                state.any_missing_retention_days = true;
            }

            let ws_locks = locks_covering(&protective_locks, ws_norm);
            let mut lock_failed = false;
            let lock_summary = if !ws_locks.is_empty() {
                format_locks(&ws_locks)
            } else if data.locks.gap.is_some() {
                state.has_unconditional_undecided = true;
                eval.undecided();
                "incomplete management lock listing".to_owned()
            } else {
                state.has_unconditional_failure = true;
                lock_failed = true;
                "none".to_owned()
            };

            let mut ws_failures = Vec::new();
            if immediate_purge {
                state.has_unconditional_failure = true;
                ws_failures.push("immediatePurgeDataOn30Days is true".to_owned());
            }
            if lock_failed {
                ws_failures.push(
                    "no CanNotDelete or ReadOnly management lock covers the workspace".to_owned(),
                );
            }
            if let Some(days) = retention_opt
                && let Some(min_days) = min_retention
                && days < u32::from(min_days)
            {
                ws_failures.push(format!(
                    "retentionInDays {days} is below the configured minimum of {min_days} days"
                ));
            }

            let ws_key = format!("workspace-{ws_idx}-{}", safe_key_fragment(&ws_name));
            let retention_str =
                retention_opt.map_or_else(|| "not reported".to_owned(), |d| format!("{d} days"));

            if !ws_failures.is_empty() {
                eval.fail();
                state.failing_rows.push((
                    ws_key,
                    "Log Analytics workspace non-compliant".to_owned(),
                    format!(
                        "{ws_name} ({ws_display}): retentionInDays={retention_str}, immediatePurgeDataOn30Days={immediate_purge}, locks={lock_summary} — {}.",
                        ws_failures.join("; ")
                    ),
                ));
            } else if retention_opt.is_none() && min_retention.is_some() {
                eval.undecided();
                state.undecided_rows.push((
                    ws_key,
                    "Log Analytics workspace retention missing".to_owned(),
                    format!(
                        "{ws_name} ({ws_display}): retentionInDays was omitted or invalid, immediatePurgeDataOn30Days={immediate_purge}, locks={lock_summary}."
                    ),
                ));
            } else {
                state.passing_rows.push((
                    ws_key,
                    "Log Analytics workspace".to_owned(),
                    format!(
                        "{ws_name} ({ws_display}): retentionInDays={retention_str}, immediatePurgeDataOn30Days={immediate_purge}, locks={lock_summary}."
                    ),
                ));
            }
        }
    }

    // 5. Direct, inherited, and group-resolved RBAC purge/delete/modify protection.
    if snapshot.all_subscription_role_assignments.gap.is_some() {
        eval.gap(
            &snapshot.all_subscription_role_assignments,
            "subscription role assignments",
        );
        state.has_unconditional_undecided = true;
        eval.undecided();
    }
    if snapshot.role_definitions.gap.is_some() {
        eval.gap(&snapshot.role_definitions, "role definitions");
        state.has_unconditional_undecided = true;
        eval.undecided();
    }

    let mut privileged_principals: BTreeSet<String> = BTreeSet::new();
    let mut has_unidentified_direct_principal = false;
    let mut has_unresolved_rbac = false;
    let mut approved_direct_count: usize = 0;
    let mut approved_group_member_count: usize = 0;
    let mut approved_group_assignments: usize = 0;
    let mut tenant_entra_gaps: BTreeMap<TenantGroupReadError, CollapsedEntraGroupGap> =
        BTreeMap::new();

    if let Some(approved_list) = &approved_admins {
        let approved_set: HashSet<String> = approved_list
            .iter()
            .map(|principal| normalize(principal))
            .collect();

        for (a_idx, assignment) in snapshot
            .all_subscription_role_assignments
            .items
            .iter()
            .enumerate()
        {
            let props = properties(assignment);
            let scope = non_empty_str(&props["scope"]).unwrap_or_default();
            if scope.is_empty() {
                has_unresolved_rbac = true;
                eval.undecided();
                state.undecided_rows.push((
                    format!("rbac-missing-scope-{a_idx}"),
                    "Role assignment scope missing".to_owned(),
                    format!(
                        "Role assignment {} omitted properties.scope, so its applicability to event log resources cannot be verified.",
                        resource_name(assignment)
                    ),
                ));
                continue;
            }
            let targets = assignment_scope_targets(&snapshot.subscription.id, scope, data);
            if !targets.any() {
                continue;
            }

            let principal_id = props["principalId"]
                .as_str()
                .map(normalize)
                .unwrap_or_default();
            let principal_type = non_empty_str(&props["principalType"]).unwrap_or("Unknown");
            let role_def_id = props["roleDefinitionId"].as_str().unwrap_or_default();
            let assign_disc = non_empty_str(&assignment["name"])
                .map(safe_key_fragment)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("assign-{a_idx}"));
            let key_pid = if principal_id.is_empty() {
                "unknown"
            } else {
                principal_id.as_str()
            };
            let obs_key = format!("log-rbac-{key_pid}-{assign_disc}-{a_idx}");

            match classify_log_role(role_def_id, &snapshot.role_definitions.items, targets) {
                LogRoleAccess::ReadOnly => {}
                LogRoleAccess::Unknown => {
                    has_unresolved_rbac = true;
                    eval.undecided();
                    state.undecided_rows.push((
                        obs_key,
                        "Unrecognised role definition".to_owned(),
                        format!(
                            "Principal {principal_id} ({principal_type}) at scope {scope} holds unrecognised role definition {role_def_id}."
                        ),
                    ));
                }
                LogRoleAccess::Privileged(role_name) => {
                    if principal_type.eq_ignore_ascii_case("ForeignGroup") {
                        has_unresolved_rbac = true;
                        eval.undecided();
                        state.undecided_rows.push((
                            obs_key,
                            "Unexpanded group role assignment".to_owned(),
                            format!(
                                "ForeignGroup {principal_id} holds {role_name} at scope {scope}; group membership cannot be expanded via ARM."
                            ),
                        ));
                    } else if principal_type.eq_ignore_ascii_case("Group") {
                        if principal_id.is_empty() {
                            has_unresolved_rbac = true;
                            eval.undecided();
                            state.undecided_rows.push((
                                obs_key,
                                "Unexpanded group role assignment".to_owned(),
                                format!(
                                    "Group role assignment for {role_name} at scope {scope} omitted principalId, so group membership cannot be verified."
                                ),
                            ));
                            continue;
                        }
                        match snapshot.entra_group_members.get(&principal_id) {
                            None => {
                                has_unresolved_rbac = true;
                                eval.undecided();
                                state.undecided_rows.push((
                                    obs_key,
                                    "Unexpanded group role assignment".to_owned(),
                                    format!(
                                        "Group {principal_id} holds {role_name} at scope {scope}; Microsoft Entra ID is not connected for this workspace, so group membership cannot be expanded."
                                    ),
                                ));
                            }
                            Some(group) => {
                                match &group.error {
                                    Some(GroupResolutionError::EntraNotConfigured) => {
                                        has_unresolved_rbac = true;
                                        eval.undecided();
                                        state.undecided_rows.push((
                                            obs_key,
                                            "Unexpanded group role assignment".to_owned(),
                                            format!(
                                                "Group {principal_id} holds {role_name} at scope {scope}; Microsoft Entra ID is not connected for this workspace, so group membership cannot be expanded."
                                            ),
                                        ));
                                        continue;
                                    }
                                    Some(GroupResolutionError::EntraDisconnected) => {
                                        has_unresolved_rbac = true;
                                        eval.undecided();
                                        state.undecided_rows.push((
                                            obs_key,
                                            "Unexpanded group role assignment".to_owned(),
                                            format!(
                                                "Group {principal_id} holds {role_name} at scope {scope}; Microsoft Entra ID is disconnected, so group membership cannot be read."
                                            ),
                                        ));
                                        continue;
                                    }
                                    Some(GroupResolutionError::DifferentTenant) => {
                                        has_unresolved_rbac = true;
                                        eval.undecided();
                                        state.undecided_rows.push((
                                            obs_key,
                                            "Unexpanded group role assignment".to_owned(),
                                            format!(
                                                "Group {principal_id} holds {role_name} at scope {scope}; the connected Microsoft Entra ID connector belongs to a different tenant, so group membership cannot be read."
                                            ),
                                        ));
                                        continue;
                                    }
                                    Some(GroupResolutionError::ReadFailed(err)) => {
                                        has_unresolved_rbac = true;
                                        eval.note_gap(true, err.reason());
                                        eval.undecided();
                                        if let Some(kind) = TenantGroupReadError::from_source(*err)
                                        {
                                            tenant_entra_gaps
                                                .entry(kind)
                                                .and_modify(|gap| {
                                                    let _ = checked_inc(&mut gap.count);
                                                })
                                                .or_insert_with(|| CollapsedEntraGroupGap {
                                                    error: *err,
                                                    count: 1,
                                                    first_target: scope.to_owned(),
                                                    first_group_id: principal_id.clone(),
                                                    first_role_name: role_name.clone(),
                                                });
                                        } else {
                                            let reason = describe_entra_group_error(*err);
                                            state.undecided_rows.push((
                                                obs_key.clone(),
                                                "Unexpanded group role assignment".to_owned(),
                                                format!(
                                                    "Group {principal_id} holds {role_name} at scope {scope}; {reason}."
                                                ),
                                            ));
                                        }
                                    }
                                    None => {}
                                }
                                if group.members.is_empty() && group.error.is_none() {
                                    state.passing_rows.push((
                                        obs_key,
                                        "Empty group role assignment".to_owned(),
                                        format!(
                                            "Group {principal_id} holds {role_name} at scope {scope} and has no user or service principal members in Microsoft Entra ID."
                                        ),
                                    ));
                                } else {
                                    let mut group_had_approved = false;
                                    for (m_idx, member) in group.members.iter().enumerate() {
                                        let member_id_norm = normalize(&member.id);
                                        let key_id = if member_id_norm.is_empty() {
                                            "unknown"
                                        } else {
                                            member_id_norm.as_str()
                                        };
                                        let member_key =
                                            format!("{obs_key}-member-{m_idx}-{key_id}");
                                        let display_suffix = member
                                            .display_name
                                            .as_deref()
                                            .map(str::trim)
                                            .filter(|name| !name.is_empty())
                                            .map(|name| format!(" ({name})"))
                                            .unwrap_or_default();
                                        let kind_label = match member.kind {
                                            GroupMemberKind::User => "User",
                                            GroupMemberKind::ServicePrincipal => "ServicePrincipal",
                                            GroupMemberKind::Other => {
                                                has_unresolved_rbac = true;
                                                eval.undecided();
                                                state.undecided_rows.push((
                                                    member_key,
                                                    "Unexpanded group role assignment".to_owned(),
                                                    format!(
                                                        "Group {principal_id} holds {role_name} at scope {scope} and contains an unrecognised directory member {}{display_suffix}.",
                                                        member.id
                                                    ),
                                                ));
                                                continue;
                                            }
                                        };
                                        if member_id_norm.is_empty() {
                                            has_unresolved_rbac = true;
                                            eval.undecided();
                                            state.undecided_rows.push((
                                                member_key,
                                                "Unexpanded group role assignment".to_owned(),
                                                format!(
                                                    "Group {principal_id} holds {role_name} at scope {scope} and contains a {kind_label} member without an object ID{display_suffix}."
                                                ),
                                            ));
                                        } else {
                                            privileged_principals.insert(member_id_norm.clone());
                                            if !approved_set.contains(&member_id_norm) {
                                                eval.fail();
                                                state.failing_rows.push((
                                                    member_key,
                                                    "Unapproved log admin principal".to_owned(),
                                                    format!(
                                                        "Unapproved {kind_label} {}{display_suffix} (via Group {principal_id}) holds {role_name} at scope {scope}.",
                                                        member.id
                                                    ),
                                                ));
                                            } else {
                                                group_had_approved = true;
                                                let _ =
                                                    checked_inc(&mut approved_group_member_count);
                                            }
                                        }
                                    }
                                    if group_had_approved {
                                        let _ = checked_inc(&mut approved_group_assignments);
                                    }
                                }
                            }
                        }
                    } else if principal_id.is_empty() {
                        has_unidentified_direct_principal = true;
                        eval.fail();
                        state.failing_rows.push((
                            obs_key,
                            "Unapproved log admin principal".to_owned(),
                            format!(
                                "Unidentified {principal_type} (missing principalId) holds {role_name} at scope {scope}."
                            ),
                        ));
                    } else {
                        privileged_principals.insert(principal_id.clone());
                        if !approved_set.contains(&principal_id) {
                            eval.fail();
                            state.failing_rows.push((
                                obs_key,
                                "Unapproved log admin principal".to_owned(),
                                format!(
                                    "Unapproved {principal_type} {principal_id} holds {role_name} at scope {scope}."
                                ),
                            ));
                        } else {
                            let _ = checked_inc(&mut approved_direct_count);
                        }
                    }
                }
            }
        }
    }

    for (kind, gap) in tenant_entra_gaps {
        let reason = describe_entra_group_error(gap.error);
        let detail = if gap.count == 1 {
            format!(
                "Group {} holds {} at scope {}; {reason}.",
                gap.first_group_id, gap.first_role_name, gap.first_target
            )
        } else {
            format!(
                "Group {} holds {} at scope {} (and {} other group assignment(s)); {reason}.",
                gap.first_group_id,
                gap.first_role_name,
                gap.first_target,
                gap.count.saturating_sub(1)
            )
        };
        eval.fact(
            kind.log_key().to_owned(),
            "Unexpanded group role assignment",
            detail,
        );
    }

    // 6. Report unset required workspace settings after structural/RBAC evaluation so confirmed
    // failures keep Outcome::Failed rather than degrading to SettingNotSet.
    if min_retention.is_none() {
        eval.missing_setting(&MIN_RETENTION_DAYS);
    }
    if approved_admins.is_none() {
        eval.missing_setting(&APPROVED_LOG_ADMIN_PRINCIPALS);
    }

    // Summary facts.
    let discovery_sources = if data.has_active_diagnostic_settings {
        "subscription diagnostic settings, Data Collection Rules, and configured additional log resource IDs"
    } else {
        "Data Collection Rules and configured additional log resource IDs"
    };
    eval.fact(
        "event-log-scope-summary".to_owned(),
        "Event log protection scope",
        format!(
            "Inspected {} log storage account(s) and {} Log Analytics workspace(s) discovered from {discovery_sources} with {} protective management lock(s) in subscription {}.",
            data.in_sub_storage_ids.len(),
            data.in_sub_workspace_ids.len(),
            protective_locks.len(),
            snapshot.subscription.id,
        ),
    );
    if approved_direct_count > 0 || approved_group_member_count > 0 {
        eval.fact(
            "approved-log-admins-summary".to_owned(),
            "Approved log admin summary",
            format!(
                "Verified {approved_direct_count} approved direct privileged assignment(s) and {approved_group_member_count} approved transitive group member(s) across {approved_group_assignments} resolved group assignment(s)."
            ),
        );
    }

    for (key, label, detail) in state
        .failing_rows
        .into_iter()
        .chain(state.undecided_rows)
        .chain(state.passing_rows)
    {
        eval.trimmable_fact(key, &label, detail);
    }

    eval.judged = Some(to_judged_value(&EventLogImmutabilityJudged::Evaluated(
        EventLogImmutabilityInputs {
            log_resources_present: true,
            has_unconditional_failure: state.has_unconditional_failure,
            has_unconditional_undecided: state.has_unconditional_undecided,
            min_observed_retention_days: state.min_observed_retention_days,
            any_missing_retention_days: state.any_missing_retention_days,
            privileged_principals: privileged_principals.into_iter().collect(),
            has_unidentified_direct_principal,
            has_unresolved_rbac,
        },
    )));
    eval
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap, HashSet};

    use chrono::{TimeZone, Utc};
    use reqwest::StatusCode;
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        azure::{
            Parameters,
            collect::{self, Refusal, Snapshot, Subscription},
            collect_immutability::{
                blob_containers_url, container_immutability_policy_url, locks_url, workspaces_url,
            },
            groups::{
                BoxFuture, GroupContext, GroupDirectory, GroupMember, GroupMemberKind,
                GroupMembers, GroupResolutionError,
            },
            rules::{self, EssentialEightSettings},
            source::{self, Fetch, RESOURCE_MANAGER, SourceError},
        },
        connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, portable},
        test_settings::{Settings, Value as SettingValue},
    };

    const SUB: &str = "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11";
    const OTHER_SUB: &str = "99999999-8888-4777-8666-555555555555";
    const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
    const ADMIN_1: &str = "11111111-2222-3333-4444-555555555555";
    const ADMIN_2: &str = "22222222-3333-4444-5555-666666666666";
    const UNAPPROVED: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const GROUP_1: &str = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";
    const OWNER_GUID: &str = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    const CONTRIBUTOR_GUID: &str = "b24988ac-6180-42a0-ab88-20f7382dd24c";
    const DATA_PURGER_GUID: &str = "150f5e0c-0603-4f03-8c7f-cf70034c4e90";
    const LOG_ANALYTICS_CONTRIB_GUID: &str = "92aaf0da-9dab-42b6-94a3-d43ce8d16293";
    const MONITORING_CONTRIB_GUID: &str = "749f88d5-cbae-40b8-bcfc-e573ddc772fa";
    const STORAGE_BLOB_CONTRIB_GUID: &str = "ba92f5b4-2d11-453d-a403-e96b0029c9fe";
    const READER_GUID: &str = "acdd72a7-3385-48ef-bd42-f606fba81ae7";
    const LAW_READER_GUID: &str = "73c42c96-874c-492b-b04d-ab87d138a893";
    const CUSTOM_PURGE_GUID: &str = "cccccccc-1111-4222-8333-444444444444";
    const CUSTOM_VM_ONLY_GUID: &str = "dddddddd-1111-4222-8333-444444444444";
    const UNKNOWN_ROLE_GUID: &str = "eeeeeeee-1111-4222-8333-444444444444";

    const SA_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/rg-logs/providers/Microsoft.Storage/storageAccounts/nwlogarchive";
    const CONTAINER_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/rg-logs/providers/Microsoft.Storage/storageAccounts/nwlogarchive/blobServices/default/containers/insights-activity-logs";
    const WS_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/rg-logs/providers/Microsoft.OperationalInsights/workspaces/nw-logs-ws";
    const EXTRA_SA_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/rg-entra/providers/Microsoft.Storage/storageAccounts/nwextraarchive";
    const EXTRA_CONTAINER_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/rg-entra/providers/Microsoft.Storage/storageAccounts/nwextraarchive/blobServices/default/containers/insights-logs-auditlogs";

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap()
    }

    fn sub_provider_url(path: &str, api: &str) -> String {
        format!("{RESOURCE_MANAGER}/subscriptions/{SUB}/providers/{path}?api-version={api}")
    }

    struct StubFetch {
        gets: HashMap<String, Result<Value, SourceError>>,
    }

    impl StubFetch {
        fn new() -> Self {
            Self {
                gets: HashMap::new(),
            }
        }

        fn set(&mut self, url: String, response: Result<Value, SourceError>) {
            self.gets.insert(url, response);
        }

        fn list(&mut self, path: &str, api: &str, items: Value) {
            self.set(sub_provider_url(path, api), Ok(json!({ "value": items })));
        }
    }

    impl Fetch for StubFetch {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.gets
                .get(&url)
                .cloned()
                .unwrap_or_else(|| Ok(json!({ "value": [] })))
        }

        async fn post_resource_graph(&self, _body: Value) -> Result<Value, SourceError> {
            Ok(json!({ "data": [] }))
        }
    }

    struct StaticGroups {
        groups: HashMap<String, GroupMembers>,
    }

    impl StaticGroups {
        fn new() -> Self {
            Self {
                groups: HashMap::new(),
            }
        }

        fn set(&mut self, group_id: &str, members: GroupMembers) {
            self.groups
                .insert(group_id.trim().to_ascii_lowercase(), members);
        }
    }

    impl GroupDirectory for StaticGroups {
        fn tenant_for(&self, _workspace: &str) -> Option<&str> {
            Some(TENANT)
        }

        fn resolve_groups<'a>(
            &'a self,
            _workspace: &'a str,
            group_ids: &'a [String],
        ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>> {
            let mut out = BTreeMap::new();
            for id in group_ids {
                let norm = id.trim().to_ascii_lowercase();
                if let Some(members) = self.groups.get(&norm) {
                    out.insert(norm, members.clone());
                }
            }
            Box::pin(async move { out })
        }
    }

    fn compliant_settings() -> Settings {
        Settings::defaults(PARAMETERS.parameters)
            .with_for(
                PARAMETERS.parameters,
                MIN_RETENTION_DAYS.key,
                SettingValue::Days { days: 90 },
            )
            .with_for(
                PARAMETERS.parameters,
                APPROVED_LOG_ADMIN_PRINCIPALS.key,
                SettingValue::Names {
                    names: vec![ADMIN_1.to_owned(), ADMIN_2.to_owned()],
                },
            )
    }

    fn role_assignment(
        name: &str,
        principal_id: &str,
        principal_type: &str,
        role_guid: &str,
        scope: &str,
    ) -> Value {
        json!({
            "id": format!("{scope}/providers/Microsoft.Authorization/roleAssignments/{name}"),
            "name": name,
            "properties": {
                "principalId": principal_id,
                "principalType": principal_type,
                "roleDefinitionId": format!("/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{role_guid}"),
                "scope": scope
            }
        })
    }

    fn compliant_fetch() -> StubFetch {
        let mut fetch = StubFetch::new();
        fetch.set(
            format!(
                "{RESOURCE_MANAGER}/subscriptions/{SUB}?api-version={}",
                collect::SUBSCRIPTIONS_API
            ),
            Ok(json!({
                "subscriptionId": SUB,
                "displayName": "Northwind Prod",
                "tenantId": TENANT,
                "state": "Enabled"
            })),
        );
        fetch.list(
            "Microsoft.Insights/diagnosticSettings",
            collect::DIAGNOSTIC_SETTINGS_API,
            json!([{
                "name": "export-activity-logs",
                "properties": {
                    "storageAccountId": SA_ID,
                    "workspaceId": WS_ID,
                    "logs": [{ "categoryGroup": "allLogs", "enabled": true }]
                }
            }]),
        );
        fetch.list(
            "Microsoft.Storage/storageAccounts",
            collect::STORAGE_API,
            json!([{
                "id": SA_ID,
                "name": "nwlogarchive",
                "properties": {
                    "supportsHttpsTrafficOnly": true,
                    "minimumTlsVersion": "TLS1_2",
                    "allowBlobPublicAccess": false,
                    "immutableStorageWithVersioning": { "enabled": true }
                }
            }]),
        );
        fetch.set(
            blob_containers_url(SA_ID),
            Ok(json!({
                "value": [
                    {
                        "id": format!("{SA_ID}/blobServices/default/containers/$logs"),
                        "name": "$logs",
                        "properties": { "hasImmutabilityPolicy": false }
                    },
                    {
                        "id": CONTAINER_ID,
                        "name": "insights-activity-logs",
                        "properties": { "hasImmutabilityPolicy": true }
                    }
                ]
            })),
        );
        fetch.set(
            container_immutability_policy_url(CONTAINER_ID),
            Ok(json!({
                "id": format!("{CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {
                    "state": "Locked",
                    "immutabilityPeriodSinceCreationInDays": 365,
                    "allowProtectedAppendWrites": true
                }
            })),
        );
        fetch.set(
            workspaces_url(SUB),
            Ok(json!({
                "value": [{
                    "id": WS_ID,
                    "name": "nw-logs-ws",
                    "properties": {
                        "retentionInDays": 365,
                        "features": { "immediatePurgeDataOn30Days": false }
                    }
                }]
            })),
        );
        fetch.set(
            locks_url(SUB),
            Ok(json!({
                "value": [{
                    "id": format!("/subscriptions/{SUB}/resourceGroups/rg-logs/providers/Microsoft.Authorization/locks/lock-logs"),
                    "name": "lock-logs",
                    "properties": { "level": "CanNotDelete" }
                }]
            })),
        );
        fetch.list(
            "Microsoft.Authorization/roleDefinitions",
            collect::PERMISSIONS_API,
            json!([
                {
                    "id": format!("/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{CUSTOM_PURGE_GUID}"),
                    "name": CUSTOM_PURGE_GUID,
                    "properties": {
                        "roleName": "Custom Log Purger",
                        "type": "CustomRole",
                        "permissions": [{
                            "actions": ["Microsoft.OperationalInsights/workspaces/purge/action"],
                            "notActions": []
                        }]
                    }
                },
                {
                    "id": format!("/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{CUSTOM_VM_ONLY_GUID}"),
                    "name": CUSTOM_VM_ONLY_GUID,
                    "properties": {
                        "roleName": "Custom VM Operator",
                        "type": "CustomRole",
                        "permissions": [{
                            "actions": ["Microsoft.Compute/virtualMachines/write"],
                            "notActions": []
                        }]
                    }
                }
            ]),
        );
        fetch.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [
                    role_assignment("a-owner", ADMIN_1, "User", OWNER_GUID, &format!("/subscriptions/{SUB}")),
                    role_assignment("a-reader", UNAPPROVED, "User", READER_GUID, &format!("/subscriptions/{SUB}")),
                    role_assignment("a-law-reader", UNAPPROVED, "User", LAW_READER_GUID, WS_ID),
                    role_assignment("a-vm-custom", UNAPPROVED, "User", CUSTOM_VM_ONLY_GUID, &format!("/subscriptions/{SUB}")),
                    role_assignment("a-unrelated-rg", UNAPPROVED, "User", CONTRIBUTOR_GUID, &format!("/subscriptions/{SUB}/resourceGroups/rg-unrelated"))
                ]
            })),
        );
        fetch
    }

    async fn run_check(
        fetch: &StubFetch,
        settings: Settings,
        groups: GroupContext<'_>,
    ) -> CheckResult {
        let mut e8 = EssentialEightSettings::defaults();
        e8.event_log_immutability = settings;
        let snap =
            collect::snapshot_with_groups(fetch, SUB, TENANT, &e8, fixed_now(), groups).await;
        let results = rules::results(
            "northwind",
            &snap,
            &Parameters::default(),
            &e8,
            fixed_now(),
            fixed_now(),
        );
        results
            .into_iter()
            .find(|r| r.collection().rule.id == RULE.id)
            .expect("event_log_immutability result present")
    }

    fn assert_replays(check: &CheckResult) {
        assert!(portable::fits("northwind", check));
        let mut keys = HashSet::new();
        for obs in check.observations() {
            assert!(
                keys.insert(obs.key.as_str()),
                "duplicate observation key: {}",
                obs.key
            );
        }
        let exported =
            portable::export("northwind", check).expect("recorded check must export cleanly");
        let replayed = exported
            .replay_judged([RULE], &[JUDGE])
            .expect("recorded check must replay offline cleanly");
        assert_eq!(replayed.outcome, check.outcome());
    }

    #[tokio::test]
    async fn compliant_locked_worm_workspace_lock_and_approved_rbac_passes_and_replays() {
        let mut fetch = compliant_fetch();
        // Add an Entra group assignment whose transitive member is ADMIN_2 (approved).
        fetch.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [
                    role_assignment("a-owner", ADMIN_1, "User", OWNER_GUID, &format!("/subscriptions/{SUB}")),
                    role_assignment("a-grp", GROUP_1, "Group", DATA_PURGER_GUID, WS_ID),
                    role_assignment("a-reader", UNAPPROVED, "User", READER_GUID, &format!("/subscriptions/{SUB}")),
                    role_assignment("a-unrelated-rg", UNAPPROVED, "User", CONTRIBUTOR_GUID, &format!("/subscriptions/{SUB}/resourceGroups/rg-unrelated"))
                ]
            })),
        );
        let mut dir = StaticGroups::new();
        dir.set(
            GROUP_1,
            GroupMembers::resolved(vec![GroupMember {
                id: ADMIN_2.to_owned(),
                kind: GroupMemberKind::User,
                display_name: Some("SOC Lead".to_owned()),
            }]),
        );

        let check = run_check(
            &fetch,
            compliant_settings(),
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await;

        assert_eq!(check.outcome(), Outcome::Passed);
        assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
        assert_replays(&check);

        // Verify allowProtectedAppendWritesAll=true + ReadOnly lock also pass.
        fetch.set(
            container_immutability_policy_url(CONTAINER_ID),
            Ok(json!({
                "id": format!("{CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {
                    "state": "Locked",
                    "immutabilityPeriodSinceCreationInDays": 90,
                    "allowProtectedAppendWritesAll": true
                }
            })),
        );
        fetch.set(
            locks_url(SUB),
            Ok(json!({
                "value": [{
                    "id": format!("/subscriptions/{SUB}/providers/Microsoft.Authorization/locks/sub-ro"),
                    "name": "sub-ro",
                    "properties": { "level": "ReadOnly" }
                }]
            })),
        );
        let check_all = run_check(
            &fetch,
            compliant_settings(),
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await;
        assert_eq!(check_all.outcome(), Outcome::Passed);
        assert_replays(&check_all);
    }

    #[tokio::test]
    async fn unlocked_missing_or_no_append_worm_policy_fails() {
        // Unlocked container immutability policy -> Failed.
        let mut fetch = compliant_fetch();
        fetch.set(
            container_immutability_policy_url(CONTAINER_ID),
            Ok(json!({
                "id": format!("{CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {
                    "state": "Unlocked",
                    "immutabilityPeriodSinceCreationInDays": 365,
                    "allowProtectedAppendWrites": true
                }
            })),
        );
        let check = run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check.outcome(), Outcome::Failed);
        assert_replays(&check);

        // Locked without allowProtectedAppendWrites / allowProtectedAppendWritesAll -> Failed.
        fetch.set(
            container_immutability_policy_url(CONTAINER_ID),
            Ok(json!({
                "id": format!("{CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {
                    "state": "Locked",
                    "immutabilityPeriodSinceCreationInDays": 365,
                    "allowProtectedAppendWrites": false
                }
            })),
        );
        let check_no_append =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_no_append.outcome(), Outcome::Failed);
        assert_replays(&check_no_append);

        // Container with hasImmutabilityPolicy=false and 404 on immutabilityPolicies/default -> Failed.
        fetch.set(
            blob_containers_url(SA_ID),
            Ok(json!({
                "value": [{
                    "id": CONTAINER_ID,
                    "name": "insights-activity-logs",
                    "properties": { "hasImmutabilityPolicy": false }
                }]
            })),
        );
        fetch.set(
            container_immutability_policy_url(CONTAINER_ID),
            Err(SourceError::NotFound),
        );
        let check_missing =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_missing.outcome(), Outcome::Failed);
        assert_replays(&check_missing);
    }

    #[tokio::test]
    async fn missing_or_unrelated_scope_management_lock_fails() {
        let mut fetch = compliant_fetch();
        fetch.set(
            locks_url(SUB),
            Ok(json!({
                "value": [{
                    "id": format!("/subscriptions/{SUB}/resourceGroups/rg-other/providers/Microsoft.Authorization/locks/other-lock"),
                    "name": "other-lock",
                    "properties": { "level": "CanNotDelete" }
                }]
            })),
        );
        let check = run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check.outcome(), Outcome::Failed);
        assert_replays(&check);
    }

    #[tokio::test]
    async fn immediate_purge_or_retention_below_minimum_fails() {
        // immediatePurgeDataOn30Days = true -> Failed.
        let mut fetch = compliant_fetch();
        fetch.set(
            workspaces_url(SUB),
            Ok(json!({
                "value": [{
                    "id": WS_ID,
                    "name": "nw-logs-ws",
                    "properties": {
                        "retentionInDays": 90,
                        "features": { "immediatePurgeDataOn30Days": true }
                    }
                }]
            })),
        );
        let check_purge =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_purge.outcome(), Outcome::Failed);
        assert_replays(&check_purge);

        // Workspace retentionInDays below minimum -> Failed.
        fetch.set(
            workspaces_url(SUB),
            Ok(json!({
                "value": [{
                    "id": WS_ID,
                    "name": "nw-logs-ws",
                    "properties": {
                        "retentionInDays": 30,
                        "features": { "immediatePurgeDataOn30Days": false }
                    }
                }]
            })),
        );
        let check_ws_ret =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_ws_ret.outcome(), Outcome::Failed);
        assert_replays(&check_ws_ret);

        // Container retention below minimum -> Failed.
        let mut fetch_sa = compliant_fetch();
        fetch_sa.set(
            container_immutability_policy_url(CONTAINER_ID),
            Ok(json!({
                "id": format!("{CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {
                    "state": "Locked",
                    "immutabilityPeriodSinceCreationInDays": 30,
                    "allowProtectedAppendWrites": true
                }
            })),
        );
        let check_sa_ret =
            run_check(&fetch_sa, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_sa_ret.outcome(), Outcome::Failed);
        assert_replays(&check_sa_ret);
    }

    #[tokio::test]
    async fn unapproved_privileged_rbac_roles_and_inherited_mg_or_group_members_fail() {
        let mg_scope = "/providers/Microsoft.Management/managementGroups/corp-root";
        for (label, role_guid, scope) in [
            ("Data Purger", DATA_PURGER_GUID, WS_ID),
            (
                "Log Analytics Contributor",
                LOG_ANALYTICS_CONTRIB_GUID,
                WS_ID,
            ),
            (
                "Contributor",
                CONTRIBUTOR_GUID,
                &format!("/subscriptions/{SUB}"),
            ),
            ("Owner", OWNER_GUID, mg_scope),
            (
                "Monitoring Contributor",
                MONITORING_CONTRIB_GUID,
                &format!("/subscriptions/{SUB}"),
            ),
            (
                "Storage Blob Data Contributor",
                STORAGE_BLOB_CONTRIB_GUID,
                SA_ID,
            ),
            ("Custom Log Purger", CUSTOM_PURGE_GUID, WS_ID),
        ] {
            let mut fetch = compliant_fetch();
            fetch.set(
                collect::subscription_all_role_assignments_url(SUB),
                Ok(json!({
                    "value": [
                        role_assignment("a-ok", ADMIN_1, "User", OWNER_GUID, &format!("/subscriptions/{SUB}")),
                        role_assignment("a-bad", UNAPPROVED, "User", role_guid, scope)
                    ]
                })),
            );
            let check = run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
            assert_eq!(check.outcome(), Outcome::Failed, "{label} must fail");
            assert_replays(&check);
        }

        // Unapproved transitive member in a resolved Entra group fails.
        let mut fetch = compliant_fetch();
        fetch.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [role_assignment("a-grp", GROUP_1, "Group", DATA_PURGER_GUID, WS_ID)]
            })),
        );
        let mut dir = StaticGroups::new();
        dir.set(
            GROUP_1,
            GroupMembers::resolved(vec![GroupMember {
                id: UNAPPROVED.to_owned(),
                kind: GroupMemberKind::User,
                display_name: Some("Unauthorized User".to_owned()),
            }]),
        );
        let check = run_check(
            &fetch,
            compliant_settings(),
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await;
        assert_eq!(check.outcome(), Outcome::Failed);
        assert_replays(&check);
    }

    #[tokio::test]
    async fn cross_sub_unexpanded_group_no_log_resources_and_unset_settings_are_insufficient_evidence()
     {
        // 1. Cross-subscription destination -> InsufficientEvidence.
        let mut fetch = compliant_fetch();
        fetch.list(
            "Microsoft.Insights/diagnosticSettings",
            collect::DIAGNOSTIC_SETTINGS_API,
            json!([{
                "name": "export-cross-sub",
                "properties": {
                    "storageAccountId": SA_ID,
                    "workspaceId": format!("/subscriptions/{OTHER_SUB}/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/central-ws"),
                    "logs": [{ "categoryGroup": "allLogs", "enabled": true }]
                }
            }]),
        );
        let check_cross =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_cross.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&check_cross);

        // 2. Unexpanded Entra group holding purge role -> InsufficientEvidence.
        let mut fetch_grp = compliant_fetch();
        fetch_grp.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [role_assignment("a-grp", GROUP_1, "Group", DATA_PURGER_GUID, WS_ID)]
            })),
        );
        let check_grp = run_check(
            &fetch_grp,
            compliant_settings(),
            GroupContext::NotConfigured,
        )
        .await;
        assert_eq!(check_grp.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&check_grp);

        // 3. Unknown custom role definition -> InsufficientEvidence.
        let mut fetch_unk = compliant_fetch();
        fetch_unk.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [role_assignment("a-unk", ADMIN_1, "User", UNKNOWN_ROLE_GUID, WS_ID)]
            })),
        );
        let check_unk = run_check(
            &fetch_unk,
            compliant_settings(),
            GroupContext::NotConfigured,
        )
        .await;
        assert_eq!(check_unk.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&check_unk);

        // 4. No configured diagnostic settings or log resources -> InsufficientEvidence (not Pass/N/A).
        let mut fetch_empty = compliant_fetch();
        fetch_empty.list(
            "Microsoft.Insights/diagnosticSettings",
            collect::DIAGNOSTIC_SETTINGS_API,
            json!([]),
        );
        let check_empty = run_check(
            &fetch_empty,
            compliant_settings(),
            GroupContext::NotConfigured,
        )
        .await;
        assert_eq!(check_empty.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&check_empty);

        // 5. Unset approved_log_admin_principals -> InsufficientEvidence + SettingNotSet.
        let fetch_ok = compliant_fetch();
        let unset_admins = Settings::defaults(PARAMETERS.parameters).with_for(
            PARAMETERS.parameters,
            MIN_RETENTION_DAYS.key,
            SettingValue::Days { days: 90 },
        );
        let check_unset_admins =
            run_check(&fetch_ok, unset_admins, GroupContext::NotConfigured).await;
        assert_eq!(check_unset_admins.outcome(), Outcome::InsufficientEvidence);
        assert!(
            check_unset_admins
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SettingNotSet)
        );
        assert_replays(&check_unset_admins);

        // 6. Unset min_retention_days -> InsufficientEvidence + SettingNotSet.
        let unset_ret = Settings::defaults(PARAMETERS.parameters).with_for(
            PARAMETERS.parameters,
            APPROVED_LOG_ADMIN_PRINCIPALS.key,
            SettingValue::Names {
                names: vec![ADMIN_1.to_owned()],
            },
        );
        let check_unset_ret = run_check(&fetch_ok, unset_ret, GroupContext::NotConfigured).await;
        assert_eq!(check_unset_ret.outcome(), Outcome::InsufficientEvidence);
        assert!(
            check_unset_ret
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SettingNotSet)
        );
        assert_replays(&check_unset_ret);
    }

    #[tokio::test]
    async fn arm_403_429_401_and_truncated_next_link_always_yield_insufficient_evidence() {
        for (err, expected_reason) in [
            (
                SourceError::PermissionDenied,
                CoverageReason::MissingPermission,
            ),
            (SourceError::RateLimited, CoverageReason::RateLimit),
            (
                SourceError::CredentialExpired,
                CoverageReason::SourceUnavailable,
            ),
        ] {
            for target_url in [
                sub_provider_url(
                    "Microsoft.Insights/diagnosticSettings",
                    collect::DIAGNOSTIC_SETTINGS_API,
                ),
                sub_provider_url(
                    "Microsoft.Insights/dataCollectionRules",
                    collect::MONITOR_DCR_API,
                ),
                sub_provider_url("Microsoft.Storage/storageAccounts", collect::STORAGE_API),
                workspaces_url(SUB),
                locks_url(SUB),
                blob_containers_url(SA_ID),
                container_immutability_policy_url(CONTAINER_ID),
                collect::subscription_all_role_assignments_url(SUB),
                sub_provider_url(
                    "Microsoft.Authorization/roleDefinitions",
                    collect::PERMISSIONS_API,
                ),
            ] {
                let mut fetch = compliant_fetch();
                fetch.set(target_url.clone(), Err(err));
                let check =
                    run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
                assert_eq!(
                    check.outcome(),
                    Outcome::InsufficientEvidence,
                    "{err:?} on {target_url} must never pass"
                );
                assert!(
                    check
                        .collection()
                        .coverage
                        .reasons()
                        .contains(&expected_reason),
                    "{err:?} on {target_url} expected reason {expected_reason:?}, got {:?}",
                    check.collection().coverage.reasons()
                );
                assert_replays(&check);
            }

            // VM-associated cross-subscription DCR read error -> InsufficientEvidence.
            let mut fetch = compliant_fetch();
            let vm_id = format!(
                "/subscriptions/{SUB}/resourceGroups/rg-logs/providers/Microsoft.Compute/virtualMachines/vm-logs"
            );
            let remote_dcr_id = format!(
                "/subscriptions/{OTHER_SUB}/resourceGroups/rg-central/providers/Microsoft.Insights/dataCollectionRules/dcr-central"
            );
            let dcr_api = collect::MONITOR_DCR_API;
            fetch.list(
                "Microsoft.Compute/virtualMachines",
                collect::COMPUTE_API,
                json!([{ "id": vm_id, "name": "vm-logs" }]),
            );
            fetch.set(
                format!(
                    "{RESOURCE_MANAGER}{vm_id}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={dcr_api}"
                ),
                Ok(json!({
                    "value": [{
                        "id": format!("{vm_id}/providers/Microsoft.Insights/dataCollectionRuleAssociations/assoc-central"),
                        "name": "assoc-central",
                        "properties": { "dataCollectionRuleId": remote_dcr_id }
                    }]
                })),
            );
            fetch.set(
                format!("{RESOURCE_MANAGER}{remote_dcr_id}?api-version={dcr_api}"),
                Err(err),
            );
            let check = run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
            assert_eq!(
                check.outcome(),
                Outcome::InsufficientEvidence,
                "{err:?} on referenced DCR must never pass"
            );
            assert!(
                check
                    .collection()
                    .coverage
                    .reasons()
                    .contains(&expected_reason),
                "{err:?} on referenced DCR expected reason {expected_reason:?}, got {:?}",
                check.collection().coverage.reasons()
            );
            assert_replays(&check);
        }

        // Truncated nextLink (repeated link => PaginationGap) on workspaces -> InsufficientEvidence.
        let mut fetch = compliant_fetch();
        let ws_page_1 = workspaces_url(SUB);
        let ws_page_2 = format!("{ws_page_1}&$skiptoken=page2");
        fetch.set(
            ws_page_1.clone(),
            Ok(json!({
                "value": [{
                    "id": WS_ID,
                    "name": "nw-logs-ws",
                    "properties": {
                        "retentionInDays": 365,
                        "features": { "immediatePurgeDataOn30Days": false }
                    }
                }],
                "nextLink": ws_page_2
            })),
        );
        fetch.set(
            ws_page_2,
            Ok(json!({
                "value": [],
                "nextLink": ws_page_1
            })),
        );
        let check = run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::PaginationGap)
        );
        assert_replays(&check);
    }

    #[tokio::test]
    async fn additional_log_resource_ids_and_pagination_follow_all_pages() {
        let mut fetch = compliant_fetch();
        let sa_page_1 = sub_provider_url("Microsoft.Storage/storageAccounts", collect::STORAGE_API);
        let sa_page_2 = format!("{sa_page_1}&$skiptoken=p2");
        fetch.set(
            sa_page_1,
            Ok(json!({
                "value": [{
                    "id": SA_ID,
                    "name": "nwlogarchive",
                    "properties": { "immutableStorageWithVersioning": { "enabled": true } }
                }],
                "nextLink": sa_page_2
            })),
        );
        fetch.set(
            sa_page_2,
            Ok(json!({
                "value": [{
                    "id": EXTRA_SA_ID,
                    "name": "nwextraarchive",
                    "properties": { "immutableStorageWithVersioning": { "enabled": true } }
                }]
            })),
        );
        fetch.set(
            blob_containers_url(EXTRA_SA_ID),
            Ok(json!({
                "value": [{
                    "id": EXTRA_CONTAINER_ID,
                    "name": "insights-logs-auditlogs",
                    "properties": { "hasImmutabilityPolicy": true }
                }]
            })),
        );
        fetch.set(
            container_immutability_policy_url(EXTRA_CONTAINER_ID),
            Ok(json!({
                "id": format!("{EXTRA_CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {
                    "state": "Locked",
                    "immutabilityPeriodSinceCreationInDays": 180,
                    "allowProtectedAppendWrites": true
                }
            })),
        );
        // Subscription-level lock covers both rg-logs and rg-entra across 2 pages of locks.
        let locks_p1 = locks_url(SUB);
        let locks_p2 = format!("{locks_p1}&$skiptoken=p2");
        fetch.set(
            locks_p1,
            Ok(json!({
                "value": [],
                "nextLink": locks_p2
            })),
        );
        fetch.set(
            locks_p2,
            Ok(json!({
                "value": [{
                    "id": format!("/subscriptions/{SUB}/providers/Microsoft.Authorization/locks/sub-lock"),
                    "name": "sub-lock",
                    "properties": { "level": "CanNotDelete" }
                }]
            })),
        );

        let settings = compliant_settings().with_for(
            PARAMETERS.parameters,
            ADDITIONAL_LOG_RESOURCE_IDS.key,
            SettingValue::Names {
                names: vec![format!("  {}  ", EXTRA_SA_ID.to_ascii_uppercase())],
            },
        );
        let check = run_check(&fetch, settings, GroupContext::NotConfigured).await;
        assert_eq!(check.outcome(), Outcome::Passed);
        assert_replays(&check);
    }

    #[test]
    fn parameter_validation_normalization_and_unreadable_replay_work() {
        // Normalization: trimmed, deduplicated, sorted, lowercased.
        let raw_admins = SettingValue::Names {
            names: vec![
                format!("  {}  ", ADMIN_2.to_ascii_uppercase()),
                ADMIN_1.to_owned(),
                ADMIN_2.to_owned(),
            ],
        };
        assert!(APPROVED_LOG_ADMIN_PRINCIPALS.accepts(&raw_admins));
        assert_eq!(
            APPROVED_LOG_ADMIN_PRINCIPALS.normalized(raw_admins),
            SettingValue::Names {
                names: vec![ADMIN_1.to_owned(), ADMIN_2.to_owned()],
            }
        );

        // Valid and invalid additional_log_resource_ids.
        assert!(valid_log_resource_id(SA_ID));
        assert!(valid_log_resource_id(WS_ID));
        assert!(!valid_log_resource_id(
            "/subscriptions/not-a-guid/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa"
        ));
        assert!(!valid_log_resource_id(
            "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1"
        ));
        assert!(!valid_log_resource_id(&format!("{SA_ID}?api-version=1")));
        assert!(!valid_log_resource_id(&format!("{SA_ID}#frag")));
        assert!(!valid_log_resource_id(&format!("{SA_ID}/")));

        // Refused subscription replays offline as InsufficientEvidence.
        let refused = Snapshot::refused(
            Subscription {
                id: SUB.to_owned(),
                name: SUB.to_owned(),
            },
            Refusal::Unreadable(SourceError::PermissionDenied),
        );
        let mut e8 = EssentialEightSettings::defaults();
        e8.event_log_immutability = compliant_settings();
        let results = rules::results(
            "northwind",
            &refused,
            &Parameters::default(),
            &e8,
            fixed_now(),
            fixed_now(),
        );
        let check = results
            .into_iter()
            .find(|r| r.collection().rule.id == RULE.id)
            .unwrap();
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&check);
    }

    #[tokio::test]
    async fn entra_group_errors_foreign_group_and_state_none_behave_safely() {
        // Entra group read errors and ForeignGroup -> InsufficientEvidence with accurate reason.
        for (error, expected_reason) in [
            (
                GroupResolutionError::ReadFailed(SourceError::PermissionDenied),
                Some(CoverageReason::MissingPermission),
            ),
            (
                GroupResolutionError::ReadFailed(SourceError::CredentialExpired),
                Some(CoverageReason::SourceUnavailable),
            ),
            (
                GroupResolutionError::ReadFailed(SourceError::RateLimited),
                Some(CoverageReason::RateLimit),
            ),
            (GroupResolutionError::EntraDisconnected, None),
            (GroupResolutionError::DifferentTenant, None),
        ] {
            let mut fetch = compliant_fetch();
            fetch.set(
                collect::subscription_all_role_assignments_url(SUB),
                Ok(json!({
                    "value": [role_assignment("a-grp", GROUP_1, "Group", DATA_PURGER_GUID, WS_ID)]
                })),
            );
            let mut dir = StaticGroups::new();
            dir.set(GROUP_1, GroupMembers::failed(error));
            let check = run_check(
                &fetch,
                compliant_settings(),
                GroupContext::Connected {
                    directory: &dir,
                    workspace: "northwind",
                },
            )
            .await;
            assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
            if let Some(reason) = expected_reason {
                assert!(
                    check.collection().coverage.reasons().contains(&reason),
                    "expected {reason:?} for {error:?}"
                );
            }
            assert_replays(&check);
        }

        // ForeignGroup holding purge role -> InsufficientEvidence.
        let mut fetch_fg = compliant_fetch();
        fetch_fg.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [role_assignment("a-fg", GROUP_1, "ForeignGroup", DATA_PURGER_GUID, WS_ID)]
            })),
        );
        let check_fg =
            run_check(&fetch_fg, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_fg.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&check_fg);

        // State::None (zero approved principals) fails when any privileged principal exists,
        // and passes when only read-only roles exist.
        let none_admins = Settings::defaults(PARAMETERS.parameters)
            .with_for(
                PARAMETERS.parameters,
                MIN_RETENTION_DAYS.key,
                SettingValue::Days { days: 90 },
            )
            .with_for(
                PARAMETERS.parameters,
                APPROVED_LOG_ADMIN_PRINCIPALS.key,
                SettingValue::Names { names: Vec::new() },
            );
        let check_none_fail = run_check(
            &compliant_fetch(),
            none_admins.clone(),
            GroupContext::NotConfigured,
        )
        .await;
        assert_eq!(check_none_fail.outcome(), Outcome::Failed);
        assert_replays(&check_none_fail);

        let mut fetch_ro_only = compliant_fetch();
        fetch_ro_only.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [
                    role_assignment("a-reader", UNAPPROVED, "User", READER_GUID, &format!("/subscriptions/{SUB}")),
                    role_assignment("a-law-reader", UNAPPROVED, "User", LAW_READER_GUID, WS_ID)
                ]
            })),
        );
        let check_none_pass =
            run_check(&fetch_ro_only, none_admins, GroupContext::NotConfigured).await;
        assert_eq!(check_none_pass.outcome(), Outcome::Passed);
        assert_replays(&check_none_pass);
    }

    #[tokio::test]
    async fn dcr_destination_discovery_and_zero_secret_leakage() {
        let mut fetch = compliant_fetch();
        // Replace diagnostic settings with DCR destinations + inject canary secret fields into
        // storage/workspace payloads to prove they never leak into observations or receipts.
        fetch.list(
            "Microsoft.Insights/diagnosticSettings",
            collect::DIAGNOSTIC_SETTINGS_API,
            json!([]),
        );
        fetch.list(
            "Microsoft.Insights/dataCollectionRules",
            collect::MONITOR_DCR_API,
            json!([{
                "id": format!("/subscriptions/{SUB}/resourceGroups/rg-logs/providers/Microsoft.Insights/dataCollectionRules/dcr-logs"),
                "name": "dcr-logs",
                "properties": {
                    "destinations": {
                        "logAnalytics": [{ "name": "law-dest", "workspaceResourceId": WS_ID }],
                        "storageAccounts": [{
                            "name": "sa-dest",
                            "storageAccountResourceId": SA_ID,
                            "containerName": "insights-activity-logs"
                        }]
                    },
                    "dataFlows": [{
                        "streams": ["Microsoft-Event"],
                        "destinations": ["law-dest", "sa-dest"]
                    }]
                }
            }]),
        );
        let canary = "SUPER_SECRET_CANARY_KEY_987654321";
        fetch.list(
            "Microsoft.Storage/storageAccounts",
            collect::STORAGE_API,
            json!([{
                "id": SA_ID,
                "name": "nwlogarchive",
                "properties": {
                    "immutableStorageWithVersioning": { "enabled": true },
                    "accessKeyCanary": canary
                }
            }]),
        );
        fetch.set(
            workspaces_url(SUB),
            Ok(json!({
                "value": [{
                    "id": WS_ID,
                    "name": "nw-logs-ws",
                    "properties": {
                        "retentionInDays": 365,
                        "features": { "immediatePurgeDataOn30Days": false },
                        "sharedKeyCanary": canary
                    }
                }]
            })),
        );
        let check = run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check.outcome(), Outcome::Passed);
        assert_replays(&check);

        let exported = portable::export("northwind", &check).unwrap();
        let serialized = serde_json::to_string(&exported).unwrap();
        assert!(
            !serialized.contains(canary),
            "credentials or secret fields must never appear in exported receipts"
        );
    }

    #[test]
    fn replay_rejects_inconsistent_or_unsorted_judged_inputs() {
        let settings = compliant_settings();
        let unsorted = Judged {
            settings: settings.clone(),
            judged: &json!({
                "kind": "evaluated",
                "data": {
                    "logResourcesPresent": true,
                    "hasUnconditionalFailure": false,
                    "hasUnconditionalUndecided": false,
                    "minObservedRetentionDays": 90,
                    "anyMissingRetentionDays": false,
                    "privilegedPrincipals": [ADMIN_2, ADMIN_1],
                    "hasUnidentifiedDirectPrincipal": false,
                    "hasUnresolvedRbac": false
                }
            }),
            finished_at: fixed_now(),
        };
        assert_eq!(judge_event_log_immutability(&unsorted), None);

        // Missing minObservedRetentionDays with all failure/undecided flags false must be rejected.
        let missing_retention = Judged {
            settings: settings.clone(),
            judged: &json!({
                "kind": "evaluated",
                "data": {
                    "logResourcesPresent": true,
                    "hasUnconditionalFailure": false,
                    "hasUnconditionalUndecided": false,
                    "minObservedRetentionDays": null,
                    "anyMissingRetentionDays": false,
                    "privilegedPrincipals": [ADMIN_1],
                    "hasUnidentifiedDirectPrincipal": false,
                    "hasUnresolvedRbac": false
                }
            }),
            finished_at: fixed_now(),
        };
        assert_eq!(judge_event_log_immutability(&missing_retention), None);

        // Changing min_retention_days in replayed settings re-judges accurately.
        let stricter = Settings::defaults(PARAMETERS.parameters)
            .with_for(
                PARAMETERS.parameters,
                MIN_RETENTION_DAYS.key,
                SettingValue::Days { days: 180 },
            )
            .with_for(
                PARAMETERS.parameters,
                APPROVED_LOG_ADMIN_PRINCIPALS.key,
                SettingValue::Names {
                    names: vec![ADMIN_1.to_owned()],
                },
            );
        let valid_payload = json!({
            "kind": "evaluated",
            "data": {
                "logResourcesPresent": true,
                "hasUnconditionalFailure": false,
                "hasUnconditionalUndecided": false,
                "minObservedRetentionDays": 90,
                "anyMissingRetentionDays": false,
                "privilegedPrincipals": [ADMIN_1],
                "hasUnidentifiedDirectPrincipal": false,
                "hasUnresolvedRbac": false
            }
        });
        assert_eq!(
            judge_event_log_immutability(&Judged {
                settings,
                judged: &valid_payload,
                finished_at: fixed_now(),
            }),
            Some(Outcome::Passed)
        );
        assert_eq!(
            judge_event_log_immutability(&Judged {
                settings: stricter,
                judged: &valid_payload,
                finished_at: fixed_now(),
            }),
            Some(Outcome::Failed)
        );
    }

    #[tokio::test]
    async fn deleted_disabled_account_iswv_and_unknown_state_replay_parity() {
        // Case A: container hasImmutabilityPolicy=false and immutabilityPolicies/default returns
        // HTTP 200 state="Deleted", period=0 with no account-level ISWV policy -> Failed + replays.
        let mut fetch_deleted = compliant_fetch();
        fetch_deleted.set(
            blob_containers_url(SA_ID),
            Ok(json!({
                "value": [{
                    "id": CONTAINER_ID,
                    "name": "insights-activity-logs",
                    "properties": { "hasImmutabilityPolicy": false }
                }]
            })),
        );
        fetch_deleted.set(
            container_immutability_policy_url(CONTAINER_ID),
            Ok(json!({
                "id": format!("{CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {
                    "state": "Deleted",
                    "immutabilityPeriodSinceCreationInDays": 0
                }
            })),
        );
        let check_deleted = run_check(
            &fetch_deleted,
            compliant_settings(),
            GroupContext::NotConfigured,
        )
        .await;
        assert_eq!(check_deleted.outcome(), Outcome::Failed);
        assert_replays(&check_deleted);

        // Case B: account-level ISWV policy state="Disabled", period=0 -> Failed + replays.
        let mut fetch_disabled = compliant_fetch();
        fetch_disabled.list(
            "Microsoft.Storage/storageAccounts",
            collect::STORAGE_API,
            json!([{
                "id": SA_ID,
                "name": "nwlogarchive",
                "properties": {
                    "immutableStorageWithVersioning": {
                        "enabled": true,
                        "immutabilityPolicy": {
                            "state": "Disabled",
                            "immutabilityPeriodSinceCreationInDays": 0
                        }
                    }
                }
            }]),
        );
        fetch_disabled.set(
            blob_containers_url(SA_ID),
            Ok(json!({
                "value": [{
                    "id": CONTAINER_ID,
                    "name": "insights-activity-logs",
                    "properties": {
                        "hasImmutabilityPolicy": false,
                        "immutableStorageWithVersioning": { "enabled": true }
                    }
                }]
            })),
        );
        fetch_disabled.set(
            container_immutability_policy_url(CONTAINER_ID),
            Ok(json!({
                "id": format!("{CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {}
            })),
        );
        let check_disabled = run_check(
            &fetch_disabled,
            compliant_settings(),
            GroupContext::NotConfigured,
        )
        .await;
        assert_eq!(check_disabled.outcome(), Outcome::Failed);
        assert_replays(&check_disabled);

        // Case C: container policy state="Deleted" with hasImmutabilityPolicy=false falls back to
        // locked account-level ISWV policy -> Passed + replays.
        let mut fetch_fallback = compliant_fetch();
        fetch_fallback.list(
            "Microsoft.Storage/storageAccounts",
            collect::STORAGE_API,
            json!([{
                "id": SA_ID,
                "name": "nwlogarchive",
                "properties": {
                    "immutableStorageWithVersioning": {
                        "enabled": true,
                        "immutabilityPolicy": {
                            "state": "Locked",
                            "immutabilityPeriodSinceCreationInDays": 365,
                            "allowProtectedAppendWrites": true
                        }
                    }
                }
            }]),
        );
        fetch_fallback.set(
            blob_containers_url(SA_ID),
            Ok(json!({
                "value": [{
                    "id": CONTAINER_ID,
                    "name": "insights-activity-logs",
                    "properties": {
                        "hasImmutabilityPolicy": false,
                        "immutableStorageWithVersioning": { "enabled": true }
                    }
                }]
            })),
        );
        fetch_fallback.set(
            container_immutability_policy_url(CONTAINER_ID),
            Ok(json!({
                "id": format!("{CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {
                    "state": "Deleted",
                    "immutabilityPeriodSinceCreationInDays": 0
                }
            })),
        );
        let check_fallback = run_check(
            &fetch_fallback,
            compliant_settings(),
            GroupContext::NotConfigured,
        )
        .await;
        assert_eq!(check_fallback.outcome(), Outcome::Passed);
        assert_replays(&check_fallback);

        // Case D: unrecognized state with period=0 < min_retention_days -> live and replay both
        // stay InsufficientEvidence (min_observed_retention_days must not be poisoned).
        let mut fetch_unknown = compliant_fetch();
        fetch_unknown.set(
            container_immutability_policy_url(CONTAINER_ID),
            Ok(json!({
                "id": format!("{CONTAINER_ID}/immutabilityPolicies/default"),
                "name": "default",
                "properties": {
                    "state": "PendingExternalReview",
                    "immutabilityPeriodSinceCreationInDays": 0
                }
            })),
        );
        let check_unknown = run_check(
            &fetch_unknown,
            compliant_settings(),
            GroupContext::NotConfigured,
        )
        .await;
        assert_eq!(check_unknown.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&check_unknown);
    }

    #[tokio::test]
    async fn storage_account_contributor_fails_workspace_only_subscription_and_resolves_entra_group()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        const STORAGE_ACCOUNT_CONTRIB_GUID: &str = "17d1049b-9a84-46fb-8f53-869881c3d3ab";

        struct CountingGroups {
            calls: AtomicUsize,
            groups: HashMap<String, GroupMembers>,
        }

        impl CountingGroups {
            fn new() -> Self {
                Self {
                    calls: AtomicUsize::new(0),
                    groups: HashMap::new(),
                }
            }

            fn set(&mut self, group_id: &str, members: GroupMembers) {
                self.groups
                    .insert(group_id.trim().to_ascii_lowercase(), members);
            }

            fn calls(&self) -> usize {
                self.calls.load(Ordering::SeqCst)
            }
        }

        impl GroupDirectory for CountingGroups {
            fn tenant_for(&self, _workspace: &str) -> Option<&str> {
                Some(TENANT)
            }

            fn resolve_groups<'a>(
                &'a self,
                _workspace: &'a str,
                group_ids: &'a [String],
            ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let mut out = BTreeMap::new();
                for id in group_ids {
                    let norm = id.trim().to_ascii_lowercase();
                    if let Some(members) = self.groups.get(&norm) {
                        out.insert(norm, members.clone());
                    }
                }
                Box::pin(async move { out })
            }
        }

        // Workspace-only diagnostic setting (no storageAccountId).
        let mut fetch = compliant_fetch();
        fetch.list(
            "Microsoft.Insights/diagnosticSettings",
            collect::DIAGNOSTIC_SETTINGS_API,
            json!([{
                "name": "export-ws-only",
                "properties": {
                    "workspaceId": WS_ID,
                    "logs": [{ "categoryGroup": "allLogs", "enabled": true }]
                }
            }]),
        );

        // Case A: direct Storage Account Contributor at subscription scope -> Failed.
        fetch.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [
                    role_assignment(
                        "a-ok",
                        ADMIN_1,
                        "User",
                        OWNER_GUID,
                        &format!("/subscriptions/{SUB}"),
                    ),
                    role_assignment(
                        "a-sac",
                        UNAPPROVED,
                        "User",
                        STORAGE_ACCOUNT_CONTRIB_GUID,
                        &format!("/subscriptions/{SUB}"),
                    )
                ]
            })),
        );
        let check_direct =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_direct.outcome(), Outcome::Failed);
        assert_replays(&check_direct);

        // Case B: Entra group holding Storage Account Contributor at subscription scope ->
        // group is resolved and unapproved member fails.
        fetch.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [
                    role_assignment(
                        "a-ok",
                        ADMIN_1,
                        "User",
                        OWNER_GUID,
                        &format!("/subscriptions/{SUB}"),
                    ),
                    role_assignment(
                        "a-sac-grp",
                        GROUP_1,
                        "Group",
                        STORAGE_ACCOUNT_CONTRIB_GUID,
                        &format!("/subscriptions/{SUB}"),
                    )
                ]
            })),
        );
        let mut dir = CountingGroups::new();
        dir.set(
            GROUP_1,
            GroupMembers::resolved(vec![GroupMember {
                id: UNAPPROVED.to_owned(),
                kind: GroupMemberKind::User,
                display_name: Some("Unauthorized Storage Admin".to_owned()),
            }]),
        );
        let check_group = run_check(
            &fetch,
            compliant_settings(),
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await;
        assert_eq!(check_group.outcome(), Outcome::Failed);
        assert_eq!(dir.calls(), 1);
        assert_replays(&check_group);

        // Case C (negative control): Storage Account Contributor scoped strictly to WS_ID
        // (no storage or diagnosticSettings target) -> Passed.
        fetch.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [
                    role_assignment(
                        "a-ok",
                        ADMIN_1,
                        "User",
                        OWNER_GUID,
                        &format!("/subscriptions/{SUB}"),
                    ),
                    role_assignment(
                        "a-sac-ws",
                        UNAPPROVED,
                        "User",
                        STORAGE_ACCOUNT_CONTRIB_GUID,
                        WS_ID,
                    )
                ]
            })),
        );
        let check_ws_scope =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_ws_scope.outcome(), Outcome::Passed);
        assert_replays(&check_ws_scope);
    }

    #[tokio::test]
    async fn storage_sas_blob_services_write_and_super_user_rbac_actions_fail() {
        const DATA_SHARE_CONTRIB_GUID: &str = "35c49d44-ccc1-4b18-8267-cfb3bacdd396";
        const CUSTOM_SAS_GUID: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
        const CUSTOM_BLOB_SVC_GUID: &str = "11111111-aaaa-4bbb-8ccc-000000000002";
        const CUSTOM_IMMUTABLE_SU_GUID: &str = "11111111-aaaa-4bbb-8ccc-000000000003";
        const CUSTOM_BLOB_SU_GUID: &str = "11111111-aaaa-4bbb-8ccc-000000000004";

        let cases = [
            (
                "Storage DataShare Contributor",
                DATA_SHARE_CONTRIB_GUID,
                "BuiltInRole",
                json!({
                    "actions": [
                        "Microsoft.Storage/storageAccounts/listAccountSas/action",
                        "Microsoft.Storage/storageAccounts/listServiceSas/action"
                    ],
                    "notActions": [],
                    "dataActions": [],
                    "notDataActions": []
                }),
            ),
            (
                "Custom Service SAS Minter",
                CUSTOM_SAS_GUID,
                "CustomRole",
                json!({
                    "actions": ["Microsoft.Storage/storageAccounts/listServiceSas/action"],
                    "notActions": [],
                    "dataActions": [],
                    "notDataActions": []
                }),
            ),
            (
                "Custom Blob Service Writer",
                CUSTOM_BLOB_SVC_GUID,
                "CustomRole",
                json!({
                    "actions": ["Microsoft.Storage/storageAccounts/blobServices/write"],
                    "notActions": [],
                    "dataActions": [],
                    "notDataActions": []
                }),
            ),
            (
                "Custom Immutable SuperUser",
                CUSTOM_IMMUTABLE_SU_GUID,
                "CustomRole",
                json!({
                    "actions": [],
                    "notActions": [],
                    "dataActions": [
                        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/immutableStorage/runAsSuperUser/action"
                    ],
                    "notDataActions": []
                }),
            ),
            (
                "Custom Blob SuperUser",
                CUSTOM_BLOB_SU_GUID,
                "CustomRole",
                json!({
                    "actions": [],
                    "notActions": [],
                    "dataActions": [
                        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/runAsSuperUser/action"
                    ],
                    "notDataActions": []
                }),
            ),
        ];

        for (role_name, role_guid, role_type, permission) in cases {
            let mut fetch = compliant_fetch();
            fetch.list(
                "Microsoft.Authorization/roleDefinitions",
                collect::PERMISSIONS_API,
                json!([{
                    "id": format!("/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{role_guid}"),
                    "name": role_guid,
                    "properties": {
                        "roleName": role_name,
                        "type": role_type,
                        "permissions": [permission]
                    }
                }]),
            );
            fetch.set(
                collect::subscription_all_role_assignments_url(SUB),
                Ok(json!({
                    "value": [
                        role_assignment("a-ok", ADMIN_1, "User", OWNER_GUID, &format!("/subscriptions/{SUB}")),
                        role_assignment("a-bad", UNAPPROVED, "User", role_guid, SA_ID)
                    ]
                })),
            );
            let check = run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
            assert_eq!(check.outcome(), Outcome::Failed, "{role_name} must fail");
            assert_replays(&check);
        }
    }

    #[tokio::test]
    async fn additional_log_resource_ids_unconnected_sub_is_undecided_and_connected_sub_defers() {
        let other_sa = format!(
            "/subscriptions/{OTHER_SUB}/resourceGroups/rg-entra/providers/Microsoft.Storage/storageAccounts/entraarchive"
        );
        let settings = compliant_settings().with_for(
            PARAMETERS.parameters,
            ADDITIONAL_LOG_RESOURCE_IDS.key,
            SettingValue::Names {
                names: vec![other_sa],
            },
        );
        let fetch = compliant_fetch();

        // Case A: single connected subscription [SUB] -> InsufficientEvidence naming the setting
        // and target subscription.
        let check_unconnected =
            run_check(&fetch, settings.clone(), GroupContext::NotConfigured).await;
        assert_eq!(check_unconnected.outcome(), Outcome::InsufficientEvidence);
        assert!(check_unconnected.observations().iter().any(|obs| {
            obs.detail.contains(ADDITIONAL_LOG_RESOURCE_IDS.key) && obs.detail.contains(OTHER_SUB)
        }));
        assert_replays(&check_unconnected);

        // Case B: multi-subscription connector with [SUB, OTHER_SUB] -> SUB defers OTHER_SUB
        // resource and passes.
        let mut e8 = EssentialEightSettings::defaults();
        e8.event_log_immutability = settings;
        let connected = [SUB.to_owned(), OTHER_SUB.to_owned()];
        let snap = collect::snapshot_with_subscriptions(
            &fetch,
            SUB,
            TENANT,
            &e8,
            fixed_now(),
            GroupContext::NotConfigured,
            &connected,
        )
        .await;
        let results = rules::results(
            "northwind",
            &snap,
            &Parameters::default(),
            &e8,
            fixed_now(),
            fixed_now(),
        );
        let check_connected = results
            .into_iter()
            .find(|r| r.collection().rule.id == RULE.id)
            .expect("event_log_immutability result present");
        assert_eq!(check_connected.outcome(), Outcome::Passed);
        assert_replays(&check_connected);
    }

    #[tokio::test]
    async fn inactive_diagnostic_settings_and_unrouted_dcrs_are_not_active_destinations() {
        // Diagnostic setting with logs: [] or omitted logs is not active.
        for diag_setting in [
            json!({
                "name": "empty-logs",
                "properties": {
                    "workspaceId": WS_ID,
                    "logs": []
                }
            }),
            json!({
                "name": "omitted-logs",
                "properties": {
                    "workspaceId": WS_ID
                }
            }),
        ] {
            let mut fetch = compliant_fetch();
            fetch.list(
                "Microsoft.Insights/diagnosticSettings",
                collect::DIAGNOSTIC_SETTINGS_API,
                json!([diag_setting]),
            );
            let check = run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
            assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
            assert!(
                check
                    .observations()
                    .iter()
                    .any(|obs| obs.key == "no-log-resources")
            );
            assert_replays(&check);
        }

        // DCR with dataFlows: [], omitted dataFlows, or unnamed destination is not active.
        for dcr in [
            json!({
                "id": format!("/subscriptions/{SUB}/resourceGroups/rg-logs/providers/Microsoft.Insights/dataCollectionRules/dcr-empty-flows"),
                "name": "dcr-empty-flows",
                "properties": {
                    "destinations": {
                        "logAnalytics": [{ "name": "law-dest", "workspaceResourceId": WS_ID }]
                    },
                    "dataFlows": []
                }
            }),
            json!({
                "id": format!("/subscriptions/{SUB}/resourceGroups/rg-logs/providers/Microsoft.Insights/dataCollectionRules/dcr-no-flows"),
                "name": "dcr-no-flows",
                "properties": {
                    "destinations": {
                        "logAnalytics": [{ "name": "law-dest", "workspaceResourceId": WS_ID }]
                    }
                }
            }),
            json!({
                "id": format!("/subscriptions/{SUB}/resourceGroups/rg-logs/providers/Microsoft.Insights/dataCollectionRules/dcr-unnamed-dest"),
                "name": "dcr-unnamed-dest",
                "properties": {
                    "destinations": {
                        "logAnalytics": [{ "workspaceResourceId": WS_ID }]
                    },
                    "dataFlows": [{
                        "streams": ["Microsoft-Event"],
                        "destinations": ["law-dest"]
                    }]
                }
            }),
        ] {
            let mut fetch = compliant_fetch();
            fetch.list(
                "Microsoft.Insights/diagnosticSettings",
                collect::DIAGNOSTIC_SETTINGS_API,
                json!([]),
            );
            fetch.list(
                "Microsoft.Insights/dataCollectionRules",
                collect::MONITOR_DCR_API,
                json!([dcr]),
            );
            let check = run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
            assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
            assert!(
                check
                    .observations()
                    .iter()
                    .any(|obs| obs.key == "no-log-resources")
            );
            assert_replays(&check);
        }
    }

    #[tokio::test]
    async fn unset_approved_log_admins_skips_entra_group_resolution() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct UncalledGroups {
            calls: AtomicUsize,
        }

        impl UncalledGroups {
            fn calls(&self) -> usize {
                self.calls.load(Ordering::SeqCst)
            }
        }

        impl GroupDirectory for UncalledGroups {
            fn tenant_for(&self, _workspace: &str) -> Option<&str> {
                Some(TENANT)
            }

            fn resolve_groups<'a>(
                &'a self,
                _workspace: &'a str,
                _group_ids: &'a [String],
            ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { BTreeMap::new() })
            }
        }

        let mut fetch = compliant_fetch();
        fetch.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [role_assignment("a-grp", GROUP_1, "Group", DATA_PURGER_GUID, WS_ID)]
            })),
        );
        let dir = UncalledGroups {
            calls: AtomicUsize::new(0),
        };
        let unset_admins = Settings::defaults(PARAMETERS.parameters).with_for(
            PARAMETERS.parameters,
            MIN_RETENTION_DAYS.key,
            SettingValue::Days { days: 90 },
        );

        let check = run_check(
            &fetch,
            unset_admins,
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await;

        assert_eq!(dir.calls(), 0);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SettingNotSet]
        );
        assert_replays(&check);
    }

    #[tokio::test]
    async fn storage_not_found_arm_codes_classify_as_not_found_and_fail_missing_worm_policy() {
        let policy_not_found = source::classify(
            StatusCode::NOT_FOUND,
            &json!({ "error": { "code": "ImmutabilityPolicyNotFound" } }),
        );
        assert_eq!(policy_not_found, SourceError::NotFound);

        let container_not_found = source::classify(
            StatusCode::NOT_FOUND,
            &json!({ "error": { "code": "ContainerNotFound" } }),
        );
        assert_eq!(container_not_found, SourceError::NotFound);

        let unknown_404 = source::classify(
            StatusCode::NOT_FOUND,
            &json!({ "error": { "code": "UnknownStorageNotFoundCode" } }),
        );
        assert_eq!(unknown_404, SourceError::Unavailable);

        // Feeding classified ImmutabilityPolicyNotFound into immutabilityPolicies/default with
        // hasImmutabilityPolicy=false confirms the missing WORM policy fails and replays.
        let mut fetch = compliant_fetch();
        fetch.set(
            blob_containers_url(SA_ID),
            Ok(json!({
                "value": [{
                    "id": CONTAINER_ID,
                    "name": "insights-activity-logs",
                    "properties": { "hasImmutabilityPolicy": false }
                }]
            })),
        );
        fetch.set(
            container_immutability_policy_url(CONTAINER_ID),
            Err(policy_not_found),
        );
        let check_failed =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_failed.outcome(), Outcome::Failed);
        assert_replays(&check_failed);

        // An unrecognized 404 error code stays SourceError::Unavailable -> InsufficientEvidence.
        fetch.set(
            container_immutability_policy_url(CONTAINER_ID),
            Err(unknown_404),
        );
        let check_unknown =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_unknown.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&check_unknown);
    }

    #[tokio::test]
    async fn log_analytics_contributor_on_dcr_only_passes_and_dcr_403_omits_no_log_resources() {
        // (a) Log Analytics Contributor scoped strictly to an in-subscription DCR stays ReadOnly.
        let mut fetch = compliant_fetch();
        let dcr_id = format!(
            "/subscriptions/{SUB}/resourceGroups/rg-logs/providers/Microsoft.Insights/dataCollectionRules/dcr-logs"
        );
        fetch.list(
            "Microsoft.Insights/dataCollectionRules",
            collect::MONITOR_DCR_API,
            json!([{
                "id": dcr_id,
                "name": "dcr-logs",
                "properties": {
                    "destinations": {
                        "logAnalytics": [{ "name": "law-dest", "workspaceResourceId": WS_ID }]
                    },
                    "dataFlows": [{
                        "streams": ["Microsoft-Event"],
                        "destinations": ["law-dest"]
                    }]
                }
            }]),
        );
        fetch.set(
            collect::subscription_all_role_assignments_url(SUB),
            Ok(json!({
                "value": [
                    role_assignment(
                        "a-ok",
                        ADMIN_1,
                        "User",
                        OWNER_GUID,
                        &format!("/subscriptions/{SUB}"),
                    ),
                    role_assignment(
                        "a-law-contrib-dcr",
                        UNAPPROVED,
                        "User",
                        LOG_ANALYTICS_CONTRIB_GUID,
                        &dcr_id,
                    )
                ]
            })),
        );
        let check_dcr_only =
            run_check(&fetch, compliant_settings(), GroupContext::NotConfigured).await;
        assert_eq!(check_dcr_only.outcome(), Outcome::Passed);
        assert_replays(&check_dcr_only);

        // (b) No active diagnostic settings + VM referencing a cross-sub DCR returning 403 ->
        // emits "Referenced DCR not read" and must NOT emit "no-log-resources".
        let mut fetch_403 = compliant_fetch();
        fetch_403.list(
            "Microsoft.Insights/diagnosticSettings",
            collect::DIAGNOSTIC_SETTINGS_API,
            json!([]),
        );
        let vm_id = format!(
            "/subscriptions/{SUB}/resourceGroups/rg-logs/providers/Microsoft.Compute/virtualMachines/vm-logs"
        );
        let remote_dcr_id = format!(
            "/subscriptions/{OTHER_SUB}/resourceGroups/rg-central/providers/Microsoft.Insights/dataCollectionRules/dcr-central"
        );
        let dcr_api = collect::MONITOR_DCR_API;
        fetch_403.list(
            "Microsoft.Compute/virtualMachines",
            collect::COMPUTE_API,
            json!([{ "id": vm_id, "name": "vm-logs" }]),
        );
        fetch_403.set(
            format!(
                "{RESOURCE_MANAGER}{vm_id}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={dcr_api}"
            ),
            Ok(json!({
                "value": [{
                    "id": format!("{vm_id}/providers/Microsoft.Insights/dataCollectionRuleAssociations/assoc-central"),
                    "name": "assoc-central",
                    "properties": { "dataCollectionRuleId": remote_dcr_id }
                }]
            })),
        );
        fetch_403.set(
            format!("{RESOURCE_MANAGER}{remote_dcr_id}?api-version={dcr_api}"),
            Err(SourceError::PermissionDenied),
        );
        let check_403 = run_check(
            &fetch_403,
            compliant_settings(),
            GroupContext::NotConfigured,
        )
        .await;
        assert_eq!(check_403.outcome(), Outcome::InsufficientEvidence);
        assert!(
            check_403
                .observations()
                .iter()
                .any(|obs| obs.label == "Referenced DCR not read")
        );
        assert!(
            !check_403
                .observations()
                .iter()
                .any(|obs| obs.key == "no-log-resources")
        );
        assert_replays(&check_403);
    }
}
