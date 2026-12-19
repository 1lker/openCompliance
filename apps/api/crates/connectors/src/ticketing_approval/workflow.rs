//! Shared workflow-transition cycle extraction and approval evaluation used by both Jira
//! non-Service Management projects and Linear.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use super::{
    ApprovalDomain, EMERGENCY_LABEL_KEY, EmergencyPolicy, RETROSPECTIVE_APPROVAL_DAYS_KEY,
    RetrospectiveWindow, SharedStanding, TicketingOverflow, normalize_token,
    should_retain_extended_cycle, when,
};

/// Fail-closed aggregation order across multiple implementation/grant cycles of one ticket.
const CYCLE_STANDING_PRIORITY: [SharedStanding; 9] = [
    SharedStanding::SelfApproved,
    SharedStanding::Unapproved,
    SharedStanding::ApprovedAfterImplementation,
    SharedStanding::ApprovedAfterGrant,
    SharedStanding::UnreadableHistory,
    SharedStanding::ApproverIdentityMissing,
    SharedStanding::SettingNotSet,
    SharedStanding::EmergencyApprovalPending,
    SharedStanding::RetrospectivelyApproved,
];

/// Actor identity abstraction shared across ticketing connectors (Jira `account_id`, Linear `id`).
pub trait TicketingActor {
    /// Stable immutable account/user identifier.
    fn actor_id(&self) -> &str;

    /// Optional human-readable display name.
    fn display_name(&self) -> Option<&str>;
}

/// Returns the trimmed non-empty actor identifier, or `None` when absent or blank.
pub fn trimmed_actor_id<A: TicketingActor>(actor: Option<&A>) -> Option<&str> {
    actor
        .map(|entry| entry.actor_id().trim())
        .filter(|id| !id.is_empty())
}

/// Formats an optional actor as `"Display Name (id)"`, `"id"`, or `"unknown"`.
pub fn format_actor<A: TicketingActor>(actor: Option<&A>) -> String {
    match actor {
        Some(actor) => match actor
            .display_name()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            Some(name) => format!("{name} ({})", actor.actor_id()),
            None => actor.actor_id().to_owned(),
        },
        None => "unknown".to_owned(),
    }
}

/// Borrowed view of one workflow status/state transition for shared cycle evaluation.
#[derive(Clone, Copy, Debug)]
pub struct WorkflowTransition<'a, A> {
    pub created_at: DateTime<Utc>,
    pub from_state: Option<&'a str>,
    pub to_state: Option<&'a str>,
    pub actor: Option<&'a A>,
}

/// Result of evaluating one implementation or access-grant cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleOutcome<A> {
    pub standing: SharedStanding,
    pub approver: Option<A>,
    pub approval_at: Option<DateTime<Utc>>,
    pub implemented_at: DateTime<Utc>,
    pub retrospective_deadline: Option<DateTime<Utc>>,
    pub missing_parameter: Option<&'static str>,
    pub reason: String,
}

/// Aggregates evaluated cycle outcomes for one ticket using fail-closed standing priority.
///
/// Returns `None` when `outcomes` is empty (for example when every extended-window candidate cycle
/// resolved as passing strictly before `standard_window_start`).
pub fn aggregate_cycle_outcomes<A>(mut outcomes: Vec<CycleOutcome<A>>) -> Option<CycleOutcome<A>> {
    for target in CYCLE_STANDING_PRIORITY {
        if let Some(pos) = outcomes.iter().position(|cycle| cycle.standing == target) {
            return Some(outcomes.swap_remove(pos));
        }
    }
    outcomes.pop()
}

/// Returns `true` when the chronologically earliest transition(s) start from a state in
/// `target_states` without an entering transition from outside `target_states` at that same
/// timestamp, proving the item was created directly in a target state.
pub(super) fn created_in_target_state<A>(
    transitions: &[WorkflowTransition<'_, A>],
    target_states: &BTreeSet<String>,
) -> bool {
    let Some(earliest_at) = transitions.iter().map(|t| t.created_at).min() else {
        return false;
    };
    let earliest_from_target = transitions.iter().any(|t| {
        t.created_at == earliest_at
            && t.from_state
                .is_some_and(|state| target_states.contains(&normalize_token(state)))
    });
    let entered_from_non_target = transitions.iter().any(|t| {
        t.created_at == earliest_at
            && t.to_state
                .is_some_and(|state| target_states.contains(&normalize_token(state)))
            && t.from_state
                .is_none_or(|state| !target_states.contains(&normalize_token(state)))
    });
    earliest_from_target && !entered_from_non_target
}

/// Returns all sorted, deduplicated timestamps at which an item entered one of `target_states`
/// (including `created_at` when created directly in a target state, or
/// `fallback_completed_at.or(created_at)` when currently in a target state with no entering
/// transitions). Returns `None` when the required fallback timestamp is missing.
pub fn target_state_entries<A>(
    transitions: &[WorkflowTransition<'_, A>],
    current_state: &str,
    fallback_completed_at: Option<DateTime<Utc>>,
    created_at: Option<DateTime<Utc>>,
    target_states: &BTreeSet<String>,
) -> Option<Vec<DateTime<Utc>>> {
    let mut entries = Vec::new();
    if created_in_target_state(transitions, target_states) {
        entries.push(created_at?);
    }
    for transition in transitions {
        if let Some(to_state) = transition.to_state
            && target_states.contains(&normalize_token(to_state))
            && transition
                .from_state
                .is_none_or(|from| !target_states.contains(&normalize_token(from)))
        {
            entries.push(transition.created_at);
        }
    }
    if entries.is_empty() && target_states.contains(&normalize_token(current_state)) {
        entries.push(fallback_completed_at.or(created_at)?);
    }
    entries.sort();
    entries.dedup();
    Some(entries)
}

/// Returns the earliest timestamp strictly after `after_entry` and at or before `up_to_next_entry`
/// at which the item transitioned out of `target_states` into a non-target state.
pub fn first_reopen_exit_between<A>(
    transitions: &[WorkflowTransition<'_, A>],
    target_states: &BTreeSet<String>,
    after_entry: DateTime<Utc>,
    up_to_next_entry: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    transitions
        .iter()
        .filter(|transition| {
            transition.created_at > after_entry
                && transition.created_at <= up_to_next_entry
                && transition
                    .from_state
                    .is_some_and(|from| target_states.contains(&normalize_token(from)))
                && transition
                    .to_state
                    .is_none_or(|to| !target_states.contains(&normalize_token(to)))
        })
        .map(|transition| transition.created_at)
        .min()
}

/// Returns `true` when the item has at least one entry into `target_states` at or after
/// `fetch_window_start` (or any entry when `fetch_window_start` is `None`).
pub fn has_target_entry_since<A>(
    transitions: &[WorkflowTransition<'_, A>],
    current_state: &str,
    fallback_completed_at: Option<DateTime<Utc>>,
    created_at: Option<DateTime<Utc>>,
    target_states: &BTreeSet<String>,
    fetch_window_start: Option<DateTime<Utc>>,
) -> bool {
    let Some(entries) = target_state_entries(
        transitions,
        current_state,
        fallback_completed_at,
        created_at,
        target_states,
    ) else {
        return false;
    };
    entries
        .into_iter()
        .any(|ts| fetch_window_start.is_none_or(|start| ts >= start))
}

/// Returns `true` when the item started in, transitioned into, or currently sits in one of
/// `target_states`.
pub fn has_target_state_or_transition<A>(
    transitions: &[WorkflowTransition<'_, A>],
    current_state: &str,
    target_states: &BTreeSet<String>,
) -> bool {
    created_in_target_state(transitions, target_states)
        || transitions.iter().any(|transition| {
            transition
                .to_state
                .is_some_and(|state| target_states.contains(&normalize_token(state)))
        })
        || target_states.contains(&normalize_token(current_state))
}

/// Returns `true` when `transition` moves into one of `approved_states` from a different state.
pub(super) fn is_approval_transition<A>(
    transition: &WorkflowTransition<'_, A>,
    approved_states: &BTreeSet<String>,
) -> bool {
    let Some(to_state) = transition.to_state.map(normalize_token) else {
        return false;
    };
    if to_state.is_empty() || !approved_states.contains(&to_state) {
        return false;
    }
    let from_state = transition.from_state.map(normalize_token);
    from_state.as_deref() != Some(to_state.as_str())
}

/// Tool-specific phrasing for shared workflow-transition approval evaluation.
#[derive(Clone, Copy, Debug)]
pub struct WorkflowCopy {
    pub item_noun: &'static str,
    pub item_noun_cap: &'static str,
    pub requester_noun: &'static str,
    pub self_approved_by: &'static str,
    pub approved_verb_phrase: &'static str,
    pub missing_actor_phrase: &'static str,
    pub post_impl_missing_actor_phrase: &'static str,
    pub retro_approved_verb_phrase: &'static str,
    pub late_approval_phrase: &'static str,
    pub pending_retro_phrase: &'static str,
    pub verifiable_approval_noun: &'static str,
    pub unapproved_emergency_noun: &'static str,
    pub post_action_reached_phrase: &'static str,
    pub change_target_noun: &'static str,
    pub access_target_noun: &'static str,
    pub no_transition_subject: &'static str,
}

impl WorkflowCopy {
    fn target_noun(&self, domain: ApprovalDomain) -> &'static str {
        match domain {
            ApprovalDomain::Change => self.change_target_noun,
            ApprovalDomain::AccessRequest => self.access_target_noun,
        }
    }
}

/// Phrasing descriptor matching Jira non-Service Management workflow status transitions.
pub const JIRA_WORKFLOW_COPY: WorkflowCopy = WorkflowCopy {
    item_noun: "ticket",
    item_noun_cap: "Ticket",
    requester_noun: "requester",
    self_approved_by: "the ticket requester via Jira workflow status transition",
    approved_verb_phrase: "Approved via Jira workflow status transition",
    missing_actor_phrase: "Jira workflow status transition into an approved status lacked an author accountId",
    post_impl_missing_actor_phrase: "Jira workflow transition into an approved status without an author accountId",
    retro_approved_verb_phrase: "approved via Jira workflow status transition",
    late_approval_phrase: "independent Jira workflow status approval",
    pending_retro_phrase: "independent Jira workflow status retrospective approval",
    verifiable_approval_noun: "verifiable independent Jira workflow status approval",
    unapproved_emergency_noun: "independent Jira workflow status approval",
    post_action_reached_phrase: "the ticket reached ",
    change_target_noun: "an implemented status",
    access_target_noun: "an access-granted status",
    no_transition_subject: "No Jira workflow status transition into an approved status was recorded",
};

/// Phrasing descriptor matching Linear workflow state transitions.
pub const LINEAR_WORKFLOW_COPY: WorkflowCopy = WorkflowCopy {
    item_noun: "issue",
    item_noun_cap: "Issue",
    requester_noun: "creator",
    self_approved_by: "the issue creator",
    approved_verb_phrase: "Transitioned into an approved Linear workflow state",
    missing_actor_phrase: "transition into an approved Linear workflow state lacked an actor identity",
    post_impl_missing_actor_phrase: "transition into an approved Linear workflow state without an actor identity",
    retro_approved_verb_phrase: "transitioned into an approved Linear workflow state",
    late_approval_phrase: "an independent Linear workflow state approval",
    pending_retro_phrase: "independent Linear workflow retrospective approval",
    verifiable_approval_noun: "verifiable independent approval transition",
    unapproved_emergency_noun: "independent approval transition",
    post_action_reached_phrase: "reaching ",
    change_target_noun: "an implemented state",
    access_target_noun: "an access-granted state",
    no_transition_subject: "No transition into an approved Linear workflow state was recorded",
};

/// Input bundle for [`evaluate_workflow_cycles`].
pub struct WorkflowCycleInput<'a, A> {
    pub transitions: &'a [WorkflowTransition<'a, A>],
    pub approved_states: &'a BTreeSet<String>,
    /// Resolve the person who must be independent of the approver at this transition.
    pub requester_at: &'a dyn Fn(DateTime<Utc>) -> Option<&'a str>,
    pub entries: &'a [DateTime<Utc>],
    pub first_candidate_idx: usize,
    pub standard_window_start: DateTime<Utc>,
    pub emergency: EmergencyPolicy<'a>,
    pub domain: ApprovalDomain,
    pub copy: &'a WorkflowCopy,
}

/// Evaluates all candidate workflow-transition cycles starting at `input.first_candidate_idx`,
/// filters out extended-window cycles that resolved as passing strictly before
/// `input.standard_window_start`, and aggregates the retained cycles fail-closed.
///
/// Enforces [`EmergencyPolicy::Inactive`] whenever `input.domain == ApprovalDomain::AccessRequest`.
/// Returns `Ok(None)` when no candidate cycle is retained.
pub fn evaluate_workflow_cycles<A: TicketingActor + Clone>(
    input: &WorkflowCycleInput<'_, A>,
) -> Result<Option<CycleOutcome<A>>, TicketingOverflow> {
    let effective_emergency = if input.domain.allows_emergency() {
        input.emergency
    } else {
        EmergencyPolicy::Inactive
    };
    let all_approval_transitions: Vec<&WorkflowTransition<'_, A>> = input
        .transitions
        .iter()
        .filter(|transition| is_approval_transition(transition, input.approved_states))
        .collect();
    let entries = input.entries;
    let capacity = entries.len().saturating_sub(input.first_candidate_idx);
    let mut retained = Vec::with_capacity(capacity);
    for idx in input.first_candidate_idx..entries.len() {
        let cycle_prior = idx.checked_sub(1).map(|prev| entries[prev]);
        let next_impl = entries.get(idx + 1).copied();
        let outcome = evaluate_workflow_cycle(
            &all_approval_transitions,
            input,
            entries[idx],
            cycle_prior,
            next_impl,
            effective_emergency,
        )?;
        if should_retain_extended_cycle(
            outcome.implemented_at,
            outcome.standing,
            outcome.approval_at,
            input.standard_window_start,
            &effective_emergency,
        )? {
            retained.push(outcome);
        }
    }
    Ok(aggregate_cycle_outcomes(retained))
}

fn evaluate_workflow_cycle<A: TicketingActor + Clone>(
    all_approval_transitions: &[&WorkflowTransition<'_, A>],
    input: &WorkflowCycleInput<'_, A>,
    cycle_impl: DateTime<Utc>,
    cycle_prior: Option<DateTime<Utc>>,
    next_impl: Option<DateTime<Utc>>,
    emergency: EmergencyPolicy<'_>,
) -> Result<CycleOutcome<A>, TicketingOverflow> {
    let requester_at = input.requester_at;
    let domain = input.domain;
    let copy = input.copy;

    // The implementer must be independent of the approval too. A fixed requester
    // (access requests and legacy rules) resolves to the same person at both times.
    let unknown_owner = || CycleOutcome {
        standing: SharedStanding::UnreadableHistory,
        approver: None,
        approval_at: None,
        implemented_at: cycle_impl,
        retrospective_deadline: None,
        missing_parameter: None,
        reason: "Assignment history and creator identity do not establish separation of duties."
            .to_owned(),
    };
    let Some(implementer) = requester_at(cycle_impl) else {
        return Ok(unknown_owner());
    };
    let owners_at = |at| requester_at(at).map(|owner| [owner, implementer]);

    let pre_impl: Vec<&WorkflowTransition<'_, A>> = all_approval_transitions
        .iter()
        .copied()
        .filter(|transition| {
            cycle_prior.is_none_or(|prior_at| transition.created_at > prior_at)
                && transition.created_at <= cycle_impl
        })
        .collect();

    let mut pre_impl_failure: Option<CycleOutcome<A>> = None;
    let mut pre_impl_self: Option<(DateTime<Utc>, A)> = None;

    if let Some(latest_at) = pre_impl.iter().map(|t| t.created_at).max() {
        let latest: Vec<&WorkflowTransition<'_, A>> = pre_impl
            .into_iter()
            .filter(|transition| transition.created_at == latest_at)
            .collect();

        let Some(owners) = owners_at(latest_at) else {
            return Ok(unknown_owner());
        };
        let mut self_actors: Vec<&A> = latest
            .iter()
            .filter_map(|transition| transition.actor)
            .filter(|actor| trimmed_actor_id(Some(*actor)).is_some_and(|id| owners.contains(&id)))
            .collect();
        self_actors.sort_by(|a, b| a.actor_id().cmp(b.actor_id()));
        if let Some(&actor) = self_actors.first() {
            pre_impl_self = Some((latest_at, actor.clone()));
            pre_impl_failure = Some(CycleOutcome {
                standing: SharedStanding::SelfApproved,
                approver: Some(actor.clone()),
                approval_at: Some(latest_at),
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "Self-approved by {} before {}; an independent approver is required.",
                    copy.self_approved_by,
                    domain.action_noun(),
                ),
            });
        } else if latest
            .iter()
            .any(|transition| trimmed_actor_id(transition.actor).is_none())
        {
            pre_impl_failure = Some(CycleOutcome {
                standing: SharedStanding::ApproverIdentityMissing,
                approver: None,
                approval_at: None,
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "The latest {} {}.",
                    domain.pre_action_adj(),
                    copy.missing_actor_phrase,
                ),
            });
        } else {
            let mut independent: Vec<&A> = latest
                .iter()
                .filter_map(|transition| transition.actor)
                .filter(|actor| {
                    trimmed_actor_id(Some(*actor)).is_some_and(|id| !owners.contains(&id))
                })
                .collect();
            independent.sort_by(|a, b| a.actor_id().cmp(b.actor_id()));
            let actor = independent[0];
            return Ok(CycleOutcome {
                standing: SharedStanding::Approved,
                approver: Some(actor.clone()),
                approval_at: Some(latest_at),
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "{} by someone other than the {} before {}.",
                    copy.approved_verb_phrase,
                    copy.requester_noun,
                    domain.action_noun(),
                ),
            });
        }
    }

    match emergency {
        EmergencyPolicy::MissingLabel => {
            return Ok(CycleOutcome {
                standing: SharedStanding::SettingNotSet,
                approver: None,
                approval_at: None,
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: Some(EMERGENCY_LABEL_KEY),
                reason: format!(
                    "{} lacks independent pre-implementation approval and emergency_label is not set, so emergency retrospective approval eligibility cannot be determined.",
                    copy.item_noun_cap,
                ),
            });
        }
        EmergencyPolicy::MissingDays { matched_label } => {
            return Ok(CycleOutcome {
                standing: SharedStanding::SettingNotSet,
                approver: None,
                approval_at: None,
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: Some(RETROSPECTIVE_APPROVAL_DAYS_KEY),
                reason: format!(
                    "{} carries emergency label '{matched_label}' and lacks independent pre-implementation approval, but retrospective_approval_days is not set.",
                    copy.item_noun_cap,
                ),
            });
        }
        EmergencyPolicy::Active {
            matched_label,
            window: duration,
            observed_at,
        } => {
            let window = RetrospectiveWindow::from_duration(cycle_impl, duration, next_impl)?;
            let deadline_text = when(Some(window.deadline));
            let in_window_retro: Vec<&WorkflowTransition<'_, A>> = all_approval_transitions
                .iter()
                .copied()
                .filter(|transition| {
                    transition.created_at > cycle_impl
                        && transition.created_at <= window.approval_upper
                })
                .collect();

            let mut self_fallback = pre_impl_self;
            if let Some(latest_at) = in_window_retro.iter().map(|t| t.created_at).max() {
                let latest: Vec<&WorkflowTransition<'_, A>> = in_window_retro
                    .into_iter()
                    .filter(|transition| transition.created_at == latest_at)
                    .collect();

                let Some(owners) = owners_at(latest_at) else {
                    return Ok(unknown_owner());
                };
                let mut self_actors: Vec<&A> = latest
                    .iter()
                    .filter_map(|transition| transition.actor)
                    .filter(|actor| {
                        trimmed_actor_id(Some(*actor)).is_some_and(|id| owners.contains(&id))
                    })
                    .collect();
                self_actors.sort_by(|a, b| a.actor_id().cmp(b.actor_id()));
                if let Some(&actor) = self_actors.first() {
                    self_fallback = Some((latest_at, actor.clone()));
                } else if latest
                    .iter()
                    .any(|transition| trimmed_actor_id(transition.actor).is_none())
                {
                    return Ok(if window.is_open(observed_at) {
                        CycleOutcome {
                            standing: SharedStanding::ApproverIdentityMissing,
                            approver: None,
                            approval_at: None,
                            implemented_at: cycle_impl,
                            retrospective_deadline: Some(window.deadline),
                            missing_parameter: None,
                            reason: format!(
                                "Emergency {} (label '{matched_label}') has a post-implementation {}; awaits verifiable independent retrospective approval until {deadline_text}.",
                                copy.item_noun, copy.post_impl_missing_actor_phrase,
                            ),
                        }
                    } else {
                        let detail = format!("without a {}.", copy.verifiable_approval_noun);
                        CycleOutcome {
                            standing: SharedStanding::Unapproved,
                            approver: None,
                            approval_at: None,
                            implemented_at: cycle_impl,
                            retrospective_deadline: Some(window.deadline),
                            missing_parameter: None,
                            reason: window.closed_window_reason(
                                copy.item_noun,
                                matched_label,
                                observed_at,
                                &detail,
                            ),
                        }
                    });
                } else {
                    let mut independent: Vec<&A> = latest
                        .iter()
                        .filter_map(|transition| transition.actor)
                        .filter(|actor| {
                            trimmed_actor_id(Some(*actor)).is_some_and(|id| !owners.contains(&id))
                        })
                        .collect();
                    independent.sort_by(|a, b| a.actor_id().cmp(b.actor_id()));
                    let actor = independent[0];
                    return Ok(CycleOutcome {
                        standing: SharedStanding::RetrospectivelyApproved,
                        approver: Some(actor.clone()),
                        approval_at: Some(latest_at),
                        implemented_at: cycle_impl,
                        retrospective_deadline: Some(window.deadline),
                        missing_parameter: None,
                        reason: format!(
                            "Emergency {} (label '{matched_label}') retrospectively {} by someone other than the {} before the retrospective deadline ({deadline_text}).",
                            copy.item_noun, copy.retro_approved_verb_phrase, copy.requester_noun,
                        ),
                    });
                }
            }

            let mut late_independent: Vec<(DateTime<Utc>, &A)> = all_approval_transitions
                .iter()
                .copied()
                .filter(|transition| {
                    transition.created_at > window.approval_upper
                        && next_impl.is_none_or(|next_at| transition.created_at <= next_at)
                })
                .filter_map(|transition| {
                    let owners = owners_at(transition.created_at)?;
                    transition
                        .actor
                        .filter(|actor| {
                            trimmed_actor_id(Some(*actor)).is_some_and(|id| !owners.contains(&id))
                        })
                        .map(|actor| (transition.created_at, actor))
                })
                .collect();
            late_independent.sort_by(|a, b| (a.0, a.1.actor_id()).cmp(&(b.0, b.1.actor_id())));
            if let Some((at, actor)) = late_independent.first().copied() {
                return Ok(CycleOutcome {
                    standing: SharedStanding::ApprovedAfterImplementation,
                    approver: Some(actor.clone()),
                    approval_at: Some(at),
                    implemented_at: cycle_impl,
                    retrospective_deadline: Some(window.deadline),
                    missing_parameter: None,
                    reason: window.late_approval_reason(
                        copy.item_noun,
                        matched_label,
                        copy.late_approval_phrase,
                        at,
                    ),
                });
            }

            if self_fallback.is_none() {
                let mut late_self: Vec<(DateTime<Utc>, &A)> = all_approval_transitions
                    .iter()
                    .copied()
                    .filter(|transition| {
                        transition.created_at > window.approval_upper
                            && next_impl.is_none_or(|next_at| transition.created_at <= next_at)
                    })
                    .filter_map(|transition| {
                        let owners = owners_at(transition.created_at)?;
                        transition
                            .actor
                            .filter(|actor| {
                                trimmed_actor_id(Some(*actor))
                                    .is_some_and(|id| owners.contains(&id))
                            })
                            .map(|actor| (transition.created_at, actor))
                    })
                    .collect();
                late_self.sort_by(|a, b| (a.0, a.1.actor_id()).cmp(&(b.0, b.1.actor_id())));
                if let Some((at, actor)) = late_self.first().copied() {
                    self_fallback = Some((at, actor.clone()));
                }
            }

            if window.is_open(observed_at) {
                return Ok(match self_fallback {
                    Some((at, actor)) => CycleOutcome {
                        standing: SharedStanding::EmergencyApprovalPending,
                        approver: Some(actor),
                        approval_at: Some(at),
                        implemented_at: cycle_impl,
                        retrospective_deadline: Some(window.deadline),
                        missing_parameter: None,
                        reason: format!(
                            "Emergency {} (label '{matched_label}') only has self-approval by the {}; awaits {} until {deadline_text}.",
                            copy.item_noun, copy.requester_noun, copy.pending_retro_phrase,
                        ),
                    },
                    None => CycleOutcome {
                        standing: SharedStanding::EmergencyApprovalPending,
                        approver: None,
                        approval_at: None,
                        implemented_at: cycle_impl,
                        retrospective_deadline: Some(window.deadline),
                        missing_parameter: None,
                        reason: format!(
                            "Emergency {} (label '{matched_label}') awaits {} until {deadline_text}.",
                            copy.item_noun, copy.pending_retro_phrase,
                        ),
                    },
                });
            }

            return Ok(match self_fallback {
                Some((at, actor)) => {
                    let detail = format!("with only self-approval by the {}.", copy.requester_noun);
                    CycleOutcome {
                        standing: SharedStanding::SelfApproved,
                        approver: Some(actor),
                        approval_at: Some(at),
                        implemented_at: cycle_impl,
                        retrospective_deadline: Some(window.deadline),
                        missing_parameter: None,
                        reason: window.closed_window_reason(
                            copy.item_noun,
                            matched_label,
                            observed_at,
                            &detail,
                        ),
                    }
                }
                None => {
                    let detail = format!("without an {}.", copy.unapproved_emergency_noun);
                    CycleOutcome {
                        standing: SharedStanding::Unapproved,
                        approver: None,
                        approval_at: None,
                        implemented_at: cycle_impl,
                        retrospective_deadline: Some(window.deadline),
                        missing_parameter: None,
                        reason: window.closed_window_reason(
                            copy.item_noun,
                            matched_label,
                            observed_at,
                            &detail,
                        ),
                    }
                }
            });
        }
        EmergencyPolicy::Inactive => {
            if let Some(failure) = pre_impl_failure {
                return Ok(failure);
            }
        }
    }

    let mut post_impl: Vec<&WorkflowTransition<'_, A>> = all_approval_transitions
        .iter()
        .copied()
        .filter(|transition| {
            let within_cycle = next_impl.is_none_or(|next_at| {
                transition.created_at <= next_at && trimmed_actor_id(transition.actor).is_some()
            });
            transition.created_at > cycle_impl && within_cycle
        })
        .collect();

    if !post_impl.is_empty() {
        post_impl.sort_by_key(|transition| transition.created_at);
        let mut known_actors: Vec<(DateTime<Utc>, &A)> = post_impl
            .iter()
            .filter_map(|transition| {
                transition
                    .actor
                    .filter(|actor| trimmed_actor_id(Some(*actor)).is_some())
                    .map(|actor| (transition.created_at, actor))
            })
            .collect();
        known_actors.sort_by(|a, b| (a.0, a.1.actor_id()).cmp(&(b.0, b.1.actor_id())));
        if known_actors
            .iter()
            .any(|(at, _)| requester_at(*at).is_none())
        {
            return Ok(unknown_owner());
        }
        let all_self = !known_actors.is_empty()
            && known_actors.iter().all(|(at, actor)| {
                owners_at(*at).is_some_and(|owners| owners.contains(&actor.actor_id().trim()))
            });
        if all_self {
            let (created_at, actor) = known_actors[0];
            return Ok(CycleOutcome {
                standing: SharedStanding::SelfApproved,
                approver: Some(actor.clone()),
                approval_at: Some(created_at),
                implemented_at: cycle_impl,
                retrospective_deadline: None,
                missing_parameter: None,
                reason: format!(
                    "Self-approved by {} after {}; independent {} approval is required.",
                    copy.self_approved_by,
                    domain.action_noun(),
                    domain.pre_action_adj(),
                ),
            });
        }
        let independent_after = known_actors.into_iter().find(|(at, actor)| {
            owners_at(*at).is_some_and(|owners| !owners.contains(&actor.actor_id().trim()))
        });
        let (created_at, actor) = match independent_after {
            Some((at, actor)) => (at, Some(actor.clone())),
            None => (post_impl[0].created_at, None),
        };
        return Ok(CycleOutcome {
            standing: domain.post_action_standing(),
            approver: actor,
            approval_at: Some(created_at),
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: None,
            reason: format!(
                "{} only after {}{}.",
                copy.approved_verb_phrase,
                copy.post_action_reached_phrase,
                copy.target_noun(domain),
            ),
        });
    }

    let reason = if cycle_prior.is_some() && !all_approval_transitions.is_empty() {
        format!(
            "{} {}.",
            copy.no_transition_subject,
            domain.prior_cycle_phrase(),
        )
    } else {
        format!(
            "{} before {}.",
            copy.no_transition_subject,
            domain.action_noun(),
        )
    };
    Ok(CycleOutcome {
        standing: SharedStanding::Unapproved,
        approver: None,
        approval_at: None,
        implemented_at: cycle_impl,
        retrospective_deadline: None,
        missing_parameter: None,
        reason,
    })
}
