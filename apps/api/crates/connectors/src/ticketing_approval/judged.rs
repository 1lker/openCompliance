//! Shared compact `JudgedInputs` / `AccessJudgedInputs` consistency checking and outcome
//! derivation for Jira Cloud and Linear portable replay judges.

use crate::connector_contract::Outcome as ContractOutcome;

/// Optional per-rule ticket breakdown carried by connectors with multiple approval mechanisms
/// (Jira Service Management records vs workflow status transitions).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApprovalRuleCounts {
    pub jsm_approval_tickets: u32,
    pub workflow_transition_tickets: u32,
}

impl ApprovalRuleCounts {
    fn total(self) -> Option<u32> {
        let jsm = self.jsm_approval_tickets;
        jsm.checked_add(self.workflow_transition_tickets)
    }
}

/// Shared compact judged counts for change-approval rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChangeJudgedCounts {
    pub judged: bool,
    pub sampled_tickets: u32,
    pub approved: u32,
    pub retrospectively_approved: u32,
    pub self_approved: u32,
    pub unapproved: u32,
    pub approved_after_implementation: u32,
    pub emergency_pending: u32,
    pub undecided: u32,
    pub rule_counts: Option<ApprovalRuleCounts>,
}

/// Normalized setting predicates required to derive a change-approval contract outcome from
/// [`ChangeJudgedCounts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangeOutcomeContext {
    pub has_blocking_or_overlap: bool,
    pub emergency_label_set: bool,
    pub retrospective_days_set: bool,
    pub has_approved_workflow_states: bool,
}

/// Shared compact judged counts for access-request approval rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccessJudgedCounts {
    pub judged: bool,
    pub sampled_tickets: u32,
    pub approved: u32,
    pub self_approved: u32,
    pub unapproved: u32,
    pub approved_after_grant: u32,
    pub undecided: u32,
    pub rule_counts: Option<ApprovalRuleCounts>,
}

/// Normalized setting predicates required to derive an access-request contract outcome from
/// [`AccessJudgedCounts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessOutcomeContext {
    pub has_blocking_or_overlap: bool,
    pub has_approved_workflow_states: bool,
}

fn rule_counts_consistent(
    rule_counts: Option<ApprovalRuleCounts>,
    sampled_tickets: u32,
    undecided: u32,
) -> bool {
    let Some(rc) = rule_counts else {
        return true;
    };
    let Some(rule_sum) = rc.total() else {
        return false;
    };
    let Some(unclassified) = sampled_tickets.checked_sub(rule_sum) else {
        return false;
    };
    unclassified <= undecided
}

fn workflow_undecided_consistent(
    rule_counts: Option<ApprovalRuleCounts>,
    has_approved_workflow_states: bool,
    sampled_tickets: u32,
    undecided: u32,
) -> bool {
    let Some(rc) = rule_counts else {
        return true;
    };
    if has_approved_workflow_states {
        return true;
    }
    let Some(rule_sum) = rc.total() else {
        return false;
    };
    let Some(unclassified) = sampled_tickets.checked_sub(rule_sum) else {
        return false;
    };
    let Some(forced_undecided) = unclassified.checked_add(rc.workflow_transition_tickets) else {
        return false;
    };
    forced_undecided <= undecided
}

/// Validates structural consistency and overflow safety of [`ChangeJudgedCounts`].
pub fn judged_change_consistent(counts: &ChangeJudgedCounts) -> bool {
    if !counts.judged {
        let rule_zero = counts.rule_counts.is_none_or(|rc| {
            rc.jsm_approval_tickets == 0 && rc.workflow_transition_tickets == 0
        });
        return counts.sampled_tickets == 0
            && counts.approved == 0
            && counts.retrospectively_approved == 0
            && counts.self_approved == 0
            && counts.unapproved == 0
            && counts.approved_after_implementation == 0
            && counts.emergency_pending == 0
            && counts.undecided == 0
            && rule_zero;
    }
    let Some(sum) = counts
        .approved
        .checked_add(counts.retrospectively_approved)
        .and_then(|n| n.checked_add(counts.self_approved))
        .and_then(|n| n.checked_add(counts.unapproved))
        .and_then(|n| n.checked_add(counts.approved_after_implementation))
        .and_then(|n| n.checked_add(counts.emergency_pending))
        .and_then(|n| n.checked_add(counts.undecided))
    else {
        return false;
    };
    sum == counts.sampled_tickets
        && rule_counts_consistent(counts.rule_counts, counts.sampled_tickets, counts.undecided)
}

/// Recomputes the change-approval contract outcome from [`ChangeJudgedCounts`] and
/// [`ChangeOutcomeContext`]. Returns `None` when counts are structurally inconsistent with the
/// recorded settings.
pub fn judged_change_outcome(
    counts: &ChangeJudgedCounts,
    ctx: ChangeOutcomeContext,
) -> Option<ContractOutcome> {
    if !judged_change_consistent(counts) {
        return None;
    }
    if ctx.has_blocking_or_overlap || !counts.judged {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    let emergency_active = ctx.emergency_label_set && ctx.retrospective_days_set;
    if !emergency_active && (counts.retrospectively_approved > 0 || counts.emergency_pending > 0) {
        return None;
    }
    if !ctx.emergency_label_set
        && ctx.retrospective_days_set
        && (counts.self_approved > 0
            || counts.unapproved > 0
            || counts.approved_after_implementation > 0)
    {
        return None;
    }
    if !workflow_undecided_consistent(
        counts.rule_counts,
        ctx.has_approved_workflow_states,
        counts.sampled_tickets,
        counts.undecided,
    ) {
        return None;
    }
    if counts.self_approved > 0
        || counts.unapproved > 0
        || counts.approved_after_implementation > 0
    {
        return Some(ContractOutcome::Failed);
    }
    let workflow_missing_approved = counts.rule_counts.is_some_and(|rc| {
        rc.workflow_transition_tickets > 0 && !ctx.has_approved_workflow_states
    });
    if workflow_missing_approved
        || counts.emergency_pending > 0
        || counts.undecided > 0
        || counts.sampled_tickets == 0
    {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    Some(ContractOutcome::Passed)
}

/// Validates structural consistency and overflow safety of [`AccessJudgedCounts`].
pub fn judged_access_consistent(counts: &AccessJudgedCounts) -> bool {
    if !counts.judged {
        let rule_zero = counts.rule_counts.is_none_or(|rc| {
            rc.jsm_approval_tickets == 0 && rc.workflow_transition_tickets == 0
        });
        return counts.sampled_tickets == 0
            && counts.approved == 0
            && counts.self_approved == 0
            && counts.unapproved == 0
            && counts.approved_after_grant == 0
            && counts.undecided == 0
            && rule_zero;
    }
    let Some(sum) = counts
        .approved
        .checked_add(counts.self_approved)
        .and_then(|n| n.checked_add(counts.unapproved))
        .and_then(|n| n.checked_add(counts.approved_after_grant))
        .and_then(|n| n.checked_add(counts.undecided))
    else {
        return false;
    };
    sum == counts.sampled_tickets
        && rule_counts_consistent(counts.rule_counts, counts.sampled_tickets, counts.undecided)
}

/// Recomputes the access-request contract outcome from [`AccessJudgedCounts`] and
/// [`AccessOutcomeContext`]. Returns `None` when counts are structurally inconsistent with the
/// recorded settings.
pub fn judged_access_outcome(
    counts: &AccessJudgedCounts,
    ctx: AccessOutcomeContext,
) -> Option<ContractOutcome> {
    if !judged_access_consistent(counts) {
        return None;
    }
    if ctx.has_blocking_or_overlap || !counts.judged {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    if !workflow_undecided_consistent(
        counts.rule_counts,
        ctx.has_approved_workflow_states,
        counts.sampled_tickets,
        counts.undecided,
    ) {
        return None;
    }
    if counts.self_approved > 0 || counts.unapproved > 0 || counts.approved_after_grant > 0 {
        return Some(ContractOutcome::Failed);
    }
    let workflow_missing_approved = counts.rule_counts.is_some_and(|rc| {
        rc.workflow_transition_tickets > 0 && !ctx.has_approved_workflow_states
    });
    if workflow_missing_approved || counts.undecided > 0 || counts.sampled_tickets == 0 {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    Some(ContractOutcome::Passed)
}
