//! The 2-Step Verification enforcement policies of the customer, read through the Cloud Identity
//! Policy API, and the rule that judges them together with the user list.
//!
//! Only a super administrator can read policies, so a refusal is insufficient evidence and never a
//! pass. A listing that did not finish gives no policies at all, so the rule never judges part of
//! the list.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use tokio::time::Instant;

use super::{
    Directory, Outcome, SourceError,
    users::{Parameters, User},
};

/// The setting that enforces 2-Step Verification, as the Policy API names it.
const SETTING: &str = "security.two_step_verification_enforcement";
/// What the rule reads of each policy.
const FIELDS: &str =
    "policies(name,customer,type,setting,policyQuery(query,orgUnit,group,sortOrder)),nextPageToken";
/// The most policies Google returns on one page of `policies.list`, from the same page.
const PAGE_SIZE: &str = "100";
/// The policy type of an administrator's own policy. Google's built-in defaults are of type
/// `SYSTEM`.
const SYSTEM: &str = "SYSTEM";

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub name: String,
    pub customer: String,
    /// `ADMIN` for a policy an administrator set, `SYSTEM` for Google's default.
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    pub setting: Setting,
    #[serde(default)]
    pub policy_query: Option<PolicyQuery>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Setting {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub value: Option<serde_json::Value>,
}

/// Who a policy applies to. Google sets `org_unit` and `group` only when a single unit or group
/// satisfies the query, and gives an empty string for a field that does not apply. A group's
/// policy also names the unit it is scoped to.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PolicyQuery {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub org_unit: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    /// Where two policies for one target disagree, the greater sort order wins.
    #[serde(default)]
    pub sort_order: Option<f64>,
}

/// The CEL filter that limits `policies.list` to the policies of this setting and customer:
/// <https://docs.cloud.google.com/identity/docs/reference/rest/v1/policies/list>. The regular
/// expression is written as Google documents it: the backslash that escapes each dot is itself
/// escaped in the filter text.
fn filter(customer_id: &str) -> String {
    let pattern = SETTING.replace('.', r"\\.");
    format!(
        "customer == \"customers/{customer_id}\" && setting.type.matches('^(settings/)?{pattern}$')"
    )
}

impl Directory {
    /// Every 2-Step Verification enforcement policy of `customer_id`. `InvalidResponse` when
    /// Google names a policy of another customer, or of another setting than the one asked for.
    pub(super) async fn list_policies(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<Policy>, SourceError> {
        let filter = filter(customer_id);
        let policies: Vec<Policy> = self
            .pages_at(
                self.policy_url(),
                FIELDS,
                &[("filter", filter.as_str()), ("pageSize", PAGE_SIZE)],
                authorization,
                deadline,
            )
            .await?;
        let customer = format!("customers/{customer_id}");
        if policies.iter().any(|policy| {
            policy.name.is_empty()
                || policy.customer != customer
                || policy.setting.kind.trim_start_matches("settings/") != SETTING
        }) {
            return Err(SourceError::InvalidResponse);
        }
        Ok(policies)
    }
}

/// Whether a unit or group enforces 2-Step Verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enforcement {
    /// Enforcement began at this time.
    InForce(DateTime<Utc>),
    /// Enforcement begins at this later time.
    Scheduled(DateTime<Utc>),
    /// Not enforced: the setting has no start time, which is Google's default, or a start time
    /// at or before the first moment of 1970, the empty timestamp that stands for enforcement
    /// turned off.
    Unset,
    /// The policy's start time is not one Google documents, or its policies disagree.
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TargetKind {
    OrgUnit,
    Group,
    /// A policy whose query names neither one unit nor one group.
    Query,
}

/// One unit or group that has an enforcement policy of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub kind: TargetKind,
    /// As Google names it, such as `orgUnits/03ph8a2z1abc`, `groups/01abc` or the query text.
    pub id: String,
    /// The unit a group's policy is scoped to, such as `orgUnits/03ph8a2z1abc`. `None` for a unit
    /// or a query, and for a group's policy that names no unit.
    pub org_unit: Option<String>,
    /// The policy that decides, the one with the greatest sort order.
    pub policy: String,
    pub enforcement: Enforcement,
}

/// The enforcement rule over a complete policy listing and, when it was read, the user list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnforcementEvaluation {
    pub outcome: Outcome,
    /// Units, then groups, then other queries with a policy of their own, each ordered by its
    /// unit and ID. Empty when the policies were not read.
    pub targets: Vec<Target>,
    /// Google's own default policies, which are not units or groups of the operator's.
    pub defaults: usize,
    /// Active accounts, outside the excluded ones, the rule judged. Zero when the user list was
    /// not read.
    pub users_evaluated: usize,
    /// Those whose own `isEnforcedIn2Sv` is false, whatever policy applies to them.
    pub users_not_enforced: Vec<User>,
}

fn enforcement_of(policy: &Policy, now: DateTime<Utc>) -> Enforcement {
    let Some(value) = policy.setting.value.as_ref() else {
        return Enforcement::Unset;
    };
    match value.get("enforcedFrom") {
        None | Some(serde_json::Value::Null) => Enforcement::Unset,
        Some(serde_json::Value::String(text)) => match DateTime::parse_from_rfc3339(text) {
            // The empty timestamp, the first moment of 1970, stands for enforcement turned off.
            Ok(from) if from.timestamp() <= 0 => Enforcement::Unset,
            Ok(from) if from.with_timezone(&Utc) <= now => {
                Enforcement::InForce(from.with_timezone(&Utc))
            }
            Ok(from) => Enforcement::Scheduled(from.with_timezone(&Utc)),
            Err(_) => Enforcement::Unreadable,
        },
        Some(_) => Enforcement::Unreadable,
    }
}

/// A target's kind, the unit a group's policy is scoped to, and its ID.
type TargetKey = (TargetKind, Option<String>, String);

/// Which target a policy decides: a group within the unit its policy is scoped to, a unit, or
/// another query. An empty field counts as absent.
fn target_of(policy: &Policy) -> TargetKey {
    let query = policy.policy_query.as_ref();
    let named = |field: Option<&String>| field.filter(|value| !value.is_empty()).cloned();
    let unit = named(query.and_then(|query| query.org_unit.as_ref()));
    let group = named(query.and_then(|query| query.group.as_ref()));
    match (unit, group) {
        (unit, Some(group)) => (TargetKind::Group, unit, group),
        (Some(unit), None) => (TargetKind::OrgUnit, None, unit),
        (None, None) => (
            TargetKind::Query,
            None,
            named(query.and_then(|query| query.query.as_ref()))
                .unwrap_or_else(|| policy.name.clone()),
        ),
    }
}

/// The policies of each target, reduced to the one the greatest sort order selects. Two policies
/// of the same sort order that disagree leave the target unreadable.
fn targets(policies: &[Policy], now: DateTime<Utc>) -> (Vec<Target>, usize) {
    let mut defaults = 0;
    let mut grouped: BTreeMap<TargetKey, Vec<(f64, &Policy)>> = BTreeMap::new();
    for policy in policies {
        if policy.kind.as_deref() == Some(SYSTEM) {
            defaults += 1;
            continue;
        }
        let order = policy
            .policy_query
            .as_ref()
            .and_then(|query| query.sort_order)
            .unwrap_or_default();
        grouped
            .entry(target_of(policy))
            .or_default()
            .push((order, policy));
    }
    let targets = grouped
        .into_iter()
        .map(|((kind, org_unit, id), candidates)| {
            let top = candidates
                .iter()
                .map(|(order, _)| *order)
                .max_by(f64::total_cmp)
                .unwrap_or_default();
            let winners: Vec<&Policy> = candidates
                .iter()
                .filter(|(order, _)| order.total_cmp(&top).is_eq())
                .map(|(_, policy)| *policy)
                .collect();
            let states: Vec<Enforcement> = winners
                .iter()
                .map(|policy| enforcement_of(policy, now))
                .collect();
            let enforcement = if states.iter().all(|state| *state == states[0]) {
                states[0]
            } else {
                Enforcement::Unreadable
            };
            Target {
                kind,
                id,
                org_unit,
                policy: winners[0].name.clone(),
                enforcement,
            }
        })
        .collect();
    (targets, defaults)
}

/// Every unit and group with an enforcement policy of its own must have enforcement in force at
/// `now`, and so must every active account's own setting. A unit with no policy of its own takes
/// the policy of the unit above it, so the accounts' own `isEnforcedIn2Sv`, which Google derives
/// from every policy that applies to them, shows the units the listing does not name. No unit
/// with a policy of its own leaves the top unit at the documented default, unset, and fails.
///
/// `policies` is `None` when the policy list was not read, and `users` when the user list was
/// not read: what one list shows to fail still fails, and nothing else can pass.
pub fn evaluate_enforcement(
    policies: Option<&[Policy]>,
    users: Option<&[User]>,
    parameters: &Parameters,
    now: DateTime<Utc>,
) -> EnforcementEvaluation {
    let (targets, defaults) = targets(policies.unwrap_or_default(), now);
    let judged: Vec<&User> = users
        .unwrap_or_default()
        .iter()
        .filter(|user| user.active() && !parameters.excluded_accounts().contains(&user.user_id))
        .collect();
    let users_not_enforced: Vec<User> = judged
        .iter()
        .filter(|user| !user.enforced)
        .map(|user| (*user).clone())
        .collect();
    let failing = targets.iter().any(|target| {
        matches!(
            target.enforcement,
            Enforcement::Scheduled(_) | Enforcement::Unset
        )
    });
    let unreadable = targets
        .iter()
        .any(|target| target.enforcement == Enforcement::Unreadable);
    let unit_policy = targets
        .iter()
        .any(|target| target.kind == TargetKind::OrgUnit);
    let outcome = if failing || !users_not_enforced.is_empty() {
        Outcome::Failed
    } else if policies.is_none() {
        Outcome::InsufficientEvidence
    } else if targets.is_empty() {
        // No policy at all is the default, unset. Users that all report enforcement contradict
        // the listing; without them, nothing does.
        if users.is_none() {
            Outcome::Failed
        } else {
            Outcome::InsufficientEvidence
        }
    } else if !unit_policy {
        // Only groups or queries have a policy: every unit keeps the default, unset.
        Outcome::Failed
    } else if users.is_none() || unreadable || judged.is_empty() {
        // Policies alone cannot show that no unit is left without one.
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    EnforcementEvaluation {
        outcome,
        targets,
        defaults,
        users_evaluated: judged.len(),
        users_not_enforced,
    }
}

#[cfg(test)]
mod tests;
