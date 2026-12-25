//! Shared ticketing approval evaluation engine for Jira Cloud and Linear rules.
//!
//! Centralizes case-insensitive setting normalization, `@1`/`@2` overlapping-setting coverage
//! replay compatibility, emergency retrospective approval windows and lookback widening,
//! workflow-transition cycle evaluation, judged-input consistency and outcome derivation, and
//! portable 64 KiB observation fitting so ticketing connectors enforce identical invariants.

mod judged;
mod workflow;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use chrono::{DateTime, Duration, Utc};

pub use self::{
    judged::{
        AccessJudgedCounts, AccessOutcomeContext, ApprovalRuleCounts, ChangeJudgedCounts,
        ChangeOutcomeContext, judged_access_consistent, judged_access_outcome,
        judged_change_consistent, judged_change_outcome,
    },
    workflow::{
        CycleOutcome, JIRA_WORKFLOW_COPY, LINEAR_WORKFLOW_COPY, TicketingActor, WorkflowCopy,
        WorkflowCycleInput, WorkflowTransition, aggregate_cycle_outcomes, evaluate_workflow_cycles,
        first_reopen_exit_between, format_actor, has_target_entry_since,
        has_target_state_or_transition, target_state_entries, trimmed_actor_id,
    },
};
use crate::connector_contract::{
    CheckResult, Coverage, CoverageReason, CoverageState, format_when, portable,
};

/// Operator setting key for the emergency retrospective approval label across ticketing rules.
pub const EMERGENCY_LABEL_KEY: &str = "emergency_label";

/// Operator setting key for the emergency retrospective approval window in days across ticketing
/// rules.
pub const RETROSPECTIVE_APPROVAL_DAYS_KEY: &str = "retrospective_approval_days";

/// Arithmetic overflow during ticket count or timestamp calculation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TicketingOverflow;

impl fmt::Display for TicketingOverflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ticketing approval arithmetic overflow")
    }
}

impl std::error::Error for TicketingOverflow {}

/// Trims surrounding whitespace and lowercases ASCII characters for case-insensitive matching.
pub fn normalize_token(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

/// `value` without the differences of upper and lower case in any language. A dotted and a dotless
/// i count as one letter, because Turkish pairs them differently (`İptal` and `iptal`, `KAPALI` and
/// `kapalı`).
fn case_folded(value: &str) -> String {
    /// What lower-casing `İ` leaves behind the `i`.
    const COMBINING_DOT_ABOVE: char = '\u{307}';
    value
        .trim()
        .to_lowercase()
        .chars()
        .filter(|letter| *letter != COMBINING_DOT_ABOVE)
        .map(|letter| if letter == 'ı' { 'i' } else { letter })
        .collect()
}

/// The names in a test's settings, to read a source's names as the same ones when only upper and
/// lower case differ. The rules compare ASCII letters alone, and stored evidence replays through
/// them, so a collector takes over the spelling of the settings before it records a name.
pub struct ConfiguredNames(BTreeMap<String, String>);

impl ConfiguredNames {
    pub fn new<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let mut spellings = BTreeMap::new();
        for name in names {
            spellings
                .entry(case_folded(name))
                .or_insert_with(|| name.to_owned());
        }
        Self(spellings)
    }

    /// The spelling in the settings of the name `read` at the source.
    pub fn spelling_of(&self, read: &str) -> Option<&str> {
        self.0.get(&case_folded(read)).map(String::as_str)
    }

    /// Gives `read` the spelling in the settings when the rules would take the two for different
    /// names.
    pub fn adopt(&self, read: &mut String) {
        if let Some(configured) = self.spelling_of(read)
            && normalize_token(configured) != normalize_token(read)
        {
            *read = configured.to_owned();
        }
    }
}

/// `name` in lower and upper case the Turkish way, for a source that ignores case by its own
/// alphabet.
pub fn turkish_cases(name: &str) -> [String; 2] {
    [
        name.replace('I', "ı").replace('İ', "i").to_lowercase(),
        name.replace('i', "İ").replace('ı', "I").to_uppercase(),
    ]
}

/// Normalizes a slice of setting names by trimming, ASCII-lowercasing, dropping blanks, sorting,
/// and deduplicating.
pub fn normalize_names(names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|name| normalize_token(name))
        .filter(|name| !name.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Normalizes an optional label value while preserving `Some("")` so blank operator inputs remain
/// distinguishable from unset (`None`) values during validation.
pub fn normalize_optional_label(value: Option<&str>) -> Option<String> {
    value.map(normalize_token)
}

/// Returns sorted, deduplicated lowercase tokens present in both optional name lists.
pub fn overlapping_tokens(first: Option<&[String]>, second: Option<&[String]>) -> Vec<String> {
    let (Some(first), Some(second)) = (first, second) else {
        return Vec::new();
    };
    let first_set: BTreeSet<String> = normalize_names(first).into_iter().collect();
    let second_set: BTreeSet<String> = normalize_names(second).into_iter().collect();
    first_set.intersection(&second_set).cloned().collect()
}

/// Returns `configured_label` when it is non-blank and matches any label in `labels`
/// case-insensitively.
pub fn matched_emergency_label<'a>(
    labels: &[String],
    configured_label: Option<&'a str>,
) -> Option<&'a str> {
    let configured = configured_label.filter(|label| !label.trim().is_empty())?;
    let target = normalize_token(configured);
    labels
        .iter()
        .any(|label| normalize_token(label) == target)
        .then_some(configured)
}

/// Appends `key` to `list` only when not already present, preserving insertion order.
pub fn push_unique(list: &mut Vec<String>, key: &str) {
    if !list.iter().any(|existing| existing == key) {
        list.push(key.to_owned());
    }
}

/// Checked increment of a `u32` ticket counter.
pub fn checked_inc(counter: &mut u32) -> Result<(), TicketingOverflow> {
    *counter = counter.checked_add(1).ok_or(TicketingOverflow)?;
    Ok(())
}

/// Formats an optional UTC timestamp for human-readable observations and reasons.
pub fn when(value: Option<DateTime<Utc>>) -> String {
    format_when(value, "none")
}

/// Trims `text` and truncates it to at most `max_chars` Unicode scalar values, appending `…` when
/// truncated.
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    let prefix: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{prefix}…")
}

/// Computes `as_of - days` using checked arithmetic, returning `None` when `days` is `None` or
/// timestamp arithmetic overflows.
pub fn window_from_days(as_of: DateTime<Utc>, days: Option<u32>) -> Option<DateTime<Utc>> {
    days.and_then(|d| Duration::try_days(i64::from(d)))
        .and_then(|window| as_of.checked_sub_signed(window))
}

/// Rebuilds a [`Coverage`] value from serialized coverage state and reasons.
pub fn rebuilt_coverage(coverage_state: CoverageState, reasons: &[CoverageReason]) -> Coverage {
    crate::connector_contract::rebuilt_coverage(coverage_state, reasons)
}

/// How overlapping approval and implementation/grant settings map to [`CoverageReason`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlapCoverageMode {
    /// Current `@2` change rules and `@1` access-request rules: emit
    /// [`CoverageReason::OverlappingSettings`] whenever approval and target settings overlap
    /// (alongside [`CoverageReason::SettingNotSet`] if other required parameters are also unset).
    OverlappingSettings,
    /// Historical `@1` change-rule replay parity: emit [`CoverageReason::SettingNotSet`] (never
    /// [`CoverageReason::OverlappingSettings`]) for both missing and overlapping settings.
    LegacySettingNotSet,
}

/// Whether `rule_version` permits emergency retrospective approval settings.
///
/// Historical `@1` change-approval receipts (`rule_version == v1_rule_version`) predate emergency
/// retrospective approvals and must reject any parameter set with `emergency_label` or
/// `retrospective_approval_days` set across stored replay, `replay_with_settings`, and
/// `decided_under` / `receipt_decides_under`.
pub fn rule_version_supports_emergency_settings(
    rule_version: &str,
    v1_rule_version: &str,
    emergency_label: Option<&str>,
    retrospective_approval_days: Option<u32>,
) -> bool {
    !(rule_version == v1_rule_version
        && (emergency_label.is_some() || retrospective_approval_days.is_some()))
}

/// Builds the early-return [`Coverage`] when required settings are unset/invalid or approval and
/// target settings overlap.
pub fn settings_block_coverage(
    observed_any: bool,
    listing_reason: Option<CoverageReason>,
    missing_non_empty: bool,
    has_overlap: bool,
    mode: OverlapCoverageMode,
) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(reason) = listing_reason {
        coverage = coverage.and(observed_any, reason);
    }
    match mode {
        OverlapCoverageMode::OverlappingSettings => {
            if missing_non_empty {
                coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
            }
            if has_overlap {
                coverage = coverage.and(observed_any, CoverageReason::OverlappingSettings);
            }
        }
        OverlapCoverageMode::LegacySettingNotSet => {
            if missing_non_empty || has_overlap {
                coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
            }
        }
    }
    coverage
}

/// Whether an approval rule evaluates change tickets or access-request tickets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalDomain {
    Change,
    AccessRequest,
}

impl ApprovalDomain {
    /// Whether emergency retrospective approval policy may apply in this domain.
    pub fn allows_emergency(self) -> bool {
        matches!(self, Self::Change)
    }

    /// Standing for an independent approval recorded only after the target action.
    pub fn post_action_standing(self) -> SharedStanding {
        match self {
            Self::Change => SharedStanding::ApprovedAfterImplementation,
            Self::AccessRequest => SharedStanding::ApprovedAfterGrant,
        }
    }

    pub fn action_noun(self) -> &'static str {
        match self {
            Self::Change => "implementation",
            Self::AccessRequest => "access was granted",
        }
    }

    pub fn pre_action_adj(self) -> &'static str {
        match self {
            Self::Change => "pre-implementation",
            Self::AccessRequest => "pre-grant",
        }
    }

    pub fn status_noun(self) -> &'static str {
        match self {
            Self::Change => "an implemented status",
            Self::AccessRequest => "an access-granted status",
        }
    }

    pub fn statuses_noun(self) -> &'static str {
        match self {
            Self::Change => "implemented statuses",
            Self::AccessRequest => "access-granted statuses",
        }
    }

    pub fn prior_cycle_phrase(self) -> &'static str {
        match self {
            Self::Change => "after the previous implementation before re-implementation",
            Self::AccessRequest => "after the previous grant before re-grant",
        }
    }
}

/// Shared cycle-level ticket standing produced by shared evaluators and mapped onto each
/// connector's serialized `TicketStanding` enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedStanding {
    Approved,
    RetrospectivelyApproved,
    SelfApproved,
    Unapproved,
    ApprovedAfterImplementation,
    ApprovedAfterGrant,
    EmergencyApprovalPending,
    UnreadableHistory,
    ApproverIdentityMissing,
    SettingNotSet,
}

/// Resolved emergency retrospective approval policy for one ticket/issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmergencyPolicy<'a> {
    /// Both emergency settings are unset, the ticket does not carry the configured label, or the
    /// domain disallows emergency retrospective approvals (`ApprovalDomain::AccessRequest`).
    Inactive,
    /// `retrospective_approval_days` is set while `emergency_label` is unset: any ticket lacking
    /// valid pre-implementation approval is undecided (`SettingNotSet`, missing `emergency_label`).
    MissingLabel,
    /// `emergency_label` is set and matched on this ticket while `retrospective_approval_days` is
    /// unset: if lacking valid pre-implementation approval, undecided (`SettingNotSet`, missing
    /// `retrospective_approval_days`).
    MissingDays { matched_label: &'a str },
    /// Both emergency settings are set and this ticket carries `matched_label`.
    Active {
        matched_label: &'a str,
        window: Duration,
        observed_at: DateTime<Utc>,
    },
}

impl EmergencyPolicy<'_> {
    /// Whether this policy actively grants a retrospective approval window for this ticket.
    fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }

    /// Computes the candidate cycle sampling start timestamp from `standard_window_start`.
    ///
    /// Widens backwards by `window` only when [`Self::Active`]; all other variants preserve
    /// `standard_window_start` unchanged.
    pub fn candidate_window_start(
        &self,
        standard_window_start: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, TicketingOverflow> {
        match *self {
            Self::Active { window, .. } => standard_window_start
                .checked_sub_signed(window)
                .ok_or(TicketingOverflow),
            Self::Inactive | Self::MissingLabel | Self::MissingDays { .. } => {
                Ok(standard_window_start)
            }
        }
    }
}

/// Resolves `(matched_emergency_label, EmergencyPolicy)` for one ticket/issue.
///
/// Emergency retrospective approvals are strictly disabled for [`ApprovalDomain::AccessRequest`]
/// and always resolve to `(None, EmergencyPolicy::Inactive)`.
pub fn resolve_emergency_policy<'a>(
    labels: &[String],
    emergency_label: Option<&'a str>,
    retrospective_approval_days: Option<u32>,
    observed_at: DateTime<Utc>,
    domain: ApprovalDomain,
) -> Result<(Option<String>, EmergencyPolicy<'a>), TicketingOverflow> {
    if !domain.allows_emergency() {
        return Ok((None, EmergencyPolicy::Inactive));
    }
    let matched_label = matched_emergency_label(labels, emergency_label);
    let policy = match (emergency_label, retrospective_approval_days) {
        (None, None) => EmergencyPolicy::Inactive,
        (None, Some(_)) => EmergencyPolicy::MissingLabel,
        (Some(_), None) => match matched_label {
            Some(label) => EmergencyPolicy::MissingDays {
                matched_label: label,
            },
            None => EmergencyPolicy::Inactive,
        },
        (Some(_), Some(days)) => match matched_label {
            Some(label) => {
                let window = Duration::try_days(i64::from(days)).ok_or(TicketingOverflow)?;
                EmergencyPolicy::Active {
                    matched_label: label,
                    window,
                    observed_at,
                }
            }
            None => EmergencyPolicy::Inactive,
        },
    };
    Ok((matched_label.map(str::to_owned), policy))
}

/// Retrospective approval window bounds for a single implementation cycle of an emergency ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetrospectiveWindow {
    /// Policy deadline (`implemented_at + retrospective_approval_days`).
    pub deadline: DateTime<Utc>,
    /// Effective upper timestamp at which a retrospective approval can still apply to this cycle
    /// (`deadline.min(next_impl)` when reopened and re-implemented, else `deadline`).
    pub approval_upper: DateTime<Utc>,
    /// Whether a subsequent re-implementation cycle at or before [`Self::deadline`]
    /// (`next_impl <= deadline`) closed this cycle's retrospective window.
    pub superseded_by_reimpl: bool,
}

impl RetrospectiveWindow {
    /// Builds a [`RetrospectiveWindow`] from an already-validated [`Duration`].
    pub fn from_duration(
        implemented_at: DateTime<Utc>,
        window: Duration,
        next_impl: Option<DateTime<Utc>>,
    ) -> Result<Self, TicketingOverflow> {
        let deadline = implemented_at
            .checked_add_signed(window)
            .ok_or(TicketingOverflow)?;
        let approval_upper = next_impl.map_or(deadline, |next| deadline.min(next));
        Ok(Self {
            deadline,
            approval_upper,
            superseded_by_reimpl: next_impl.is_some_and(|next| next <= deadline),
        })
    }

    /// Whether this cycle is still open for retrospective approval as of `observed_at`.
    ///
    /// A cycle superseded by a recorded re-implementation is never open — including at the
    /// boundary `observed_at == next_impl <= deadline` — because re-implementation has already
    /// closed the earlier cycle.
    pub fn is_open(&self, observed_at: DateTime<Utc>) -> bool {
        !self.superseded_by_reimpl && observed_at <= self.deadline
    }

    /// Whether a subsequent re-implementation closed this cycle strictly before [`Self::deadline`].
    fn closed_before_deadline(&self) -> bool {
        self.approval_upper < self.deadline
    }

    /// Produces the failure reason when an independent retrospective approval completed at
    /// `approval_at` after the cycle's valid approval upper bound.
    pub fn late_approval_reason(
        &self,
        item_noun: &str,
        matched_label: &str,
        approval_phrase: &str,
        approval_at: DateTime<Utc>,
    ) -> String {
        let deadline_text = when(Some(self.deadline));
        if approval_at > self.deadline {
            format!(
                "Emergency {item_noun} (label '{matched_label}') received {approval_phrase} only after the retrospective approval deadline ({deadline_text})."
            )
        } else {
            let upper_text = when(Some(self.approval_upper));
            format!(
                "Emergency {item_noun} (label '{matched_label}') received {approval_phrase} only after the {item_noun} was re-implemented ({upper_text}), closing the earlier cycle's retrospective window before the deadline ({deadline_text})."
            )
        }
    }

    /// Produces the failure reason when a closed retrospective window ended without a timely
    /// independent approval (`detail` supplies the trailing clause ending with a period).
    pub fn closed_window_reason(
        &self,
        item_noun: &str,
        matched_label: &str,
        observed_at: DateTime<Utc>,
        detail: &str,
    ) -> String {
        let deadline_text = when(Some(self.deadline));
        if self.superseded_by_reimpl && observed_at <= self.deadline {
            if self.closed_before_deadline() {
                let upper_text = when(Some(self.approval_upper));
                format!(
                    "Emergency {item_noun} (label '{matched_label}') had its earlier cycle's retrospective window closed when the {item_noun} was re-implemented ({upper_text}, before the deadline {deadline_text}) {detail}"
                )
            } else {
                format!(
                    "Emergency {item_noun} (label '{matched_label}') had its earlier cycle's retrospective window closed when the {item_noun} was re-implemented at the retrospective deadline ({deadline_text}) {detail}"
                )
            }
        } else {
            format!(
                "Emergency {item_noun} (label '{matched_label}') passed its retrospective approval deadline ({deadline_text}) {detail}"
            )
        }
    }
}

/// Computes the effective upstream collection lookback window in days.
///
/// When both a non-blank `emergency_label` and `retrospective_approval_days` are configured,
/// widens `lookback_days` by `retrospective_approval_days` (saturating) so labeled emergency
/// tickets whose retrospective deadline falls within `lookback_days` remain collected past deadline
/// expiration even when `retrospective_approval_days >= lookback_days`.
pub fn effective_collection_days(
    lookback_days: Option<u32>,
    emergency_label: Option<&str>,
    retrospective_approval_days: Option<u32>,
) -> Option<u32> {
    let lookback = lookback_days?;
    match (emergency_label, retrospective_approval_days) {
        (Some(label), Some(retro)) if !label.trim().is_empty() => {
            Some(lookback.saturating_add(retro))
        }
        _ => Some(lookback),
    }
}

/// Whether a stored collection window covers a requested window, accounting for emergency
/// lookback widening and emergency label changes.
///
/// Requires `req_days <= stored_days` (non-emergency coverage) AND either:
/// - `req_effective <= stored_days` (all tickets were collected across the entire requested
///   effective window regardless of emergency label), OR
/// - the normalized emergency label matches AND `req_effective <= stored_effective`.
pub fn parameters_cover_window(
    stored_days: u32,
    stored_emergency_label: Option<&str>,
    stored_retrospective_days: Option<u32>,
    req_days: u32,
    req_emergency_label: Option<&str>,
    req_retrospective_days: Option<u32>,
) -> bool {
    let stored_label = stored_emergency_label
        .map(normalize_token)
        .filter(|label| !label.is_empty());
    let req_label = req_emergency_label
        .map(normalize_token)
        .filter(|label| !label.is_empty());
    let stored_effective = effective_collection_days(
        Some(stored_days),
        stored_label.as_deref(),
        stored_retrospective_days,
    )
    .unwrap_or(stored_days);
    let req_effective =
        effective_collection_days(Some(req_days), req_label.as_deref(), req_retrospective_days)
            .unwrap_or(req_days);

    req_days <= stored_days
        && (req_effective <= stored_days
            || (stored_label == req_label && req_effective <= stored_effective))
}

/// Decides whether an evaluated cycle should be retained in the audit sample.
///
/// - Cycles implemented at or after `standard_window_start` (`obs - L`) are always retained.
/// - Cycles implemented strictly before `standard_window_start` are retained only when
///   `emergency` is [`EmergencyPolicy::Active`], `implemented_at >= obs - (L + R)` (deadline on
///   or after `standard_window_start`), and the cycle did NOT already resolve as passing strictly
///   before `standard_window_start` (`Approved`, or `RetrospectivelyApproved` with
///   `approval_at < Some(standard_window_start)`). All pending, undecided, in-window
///   retrospective, and failed cycles remain retained (failing closed).
pub fn should_retain_extended_cycle(
    implemented_at: DateTime<Utc>,
    standing: SharedStanding,
    approval_at: Option<DateTime<Utc>>,
    standard_window_start: DateTime<Utc>,
    emergency: &EmergencyPolicy<'_>,
) -> Result<bool, TicketingOverflow> {
    if implemented_at >= standard_window_start {
        return Ok(true);
    }
    let candidate_start = emergency.candidate_window_start(standard_window_start)?;
    if !emergency.is_active() || implemented_at < candidate_start {
        return Ok(false);
    }
    let resolved_passing_before_window = match standing {
        SharedStanding::Approved => true,
        SharedStanding::RetrospectivelyApproved => {
            approval_at.is_some_and(|at| at < standard_window_start)
        }
        _ => false,
    };
    Ok(!resolved_passing_before_window)
}

/// Builds the largest prefix of `count` per-item observations whose portable export fits within
/// [`crate::connector_contract::portable::MAX_BYTES`].
pub fn fit_portable_observations<F>(workspace: &str, count: usize, build: F) -> CheckResult
where
    F: Fn(usize) -> CheckResult,
{
    let whole = build(count);
    if count == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, count);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &build(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    build(fitting)
}
