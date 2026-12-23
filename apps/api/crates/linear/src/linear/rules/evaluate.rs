//! Unified pure evaluation engine for Linear change-approval and access-request-approval checks.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};

use super::types::{
    AccessJudgedInputs, AccessParameters, Actor, ApprovalAssignment, Assessment, AssignmentChange,
    AttachmentsFetch, HistoryFetch, Inputs, JudgedInputs, LinkedPullRequest, ObservedTicket,
    Outcome, Parameters, ReplayError, SourceError, StateTransition, TicketResult, TicketStanding,
    coverage_reason,
};
use crate::{
    connector_contract::{Coverage, CoverageReason, settle},
    test_settings::Settings,
    ticketing_approval::{
        ApprovalDomain, CycleOutcome, LINEAR_WORKFLOW_COPY, OverlapCoverageMode, SharedStanding,
        WorkflowCopy, WorkflowCycleInput, WorkflowTransition, checked_inc,
        evaluate_workflow_cycles, has_target_state_or_transition, normalize_token, push_unique,
        resolve_emergency_policy, settings_block_coverage, target_state_entries, trimmed_actor_id,
    },
};

fn deduplicated_tickets(tickets: &[ObservedTicket]) -> Vec<&ObservedTicket> {
    let mut by_id: BTreeMap<&str, &ObservedTicket> = BTreeMap::new();
    for ticket in tickets {
        let id_key = if ticket.issue_id.trim().is_empty() {
            ticket.identifier.as_str()
        } else {
            ticket.issue_id.as_str()
        };
        by_id.insert(id_key, ticket);
    }
    let mut list: Vec<&ObservedTicket> = by_id.into_values().collect();
    list.sort_by(|a, b| (&a.identifier, &a.issue_id).cmp(&(&b.identifier, &b.issue_id)));
    list
}

fn workflow_transitions(transitions: &[StateTransition]) -> Vec<WorkflowTransition<'_, Actor>> {
    transitions
        .iter()
        .map(|transition| WorkflowTransition {
            created_at: transition.created_at,
            from_state: transition.from_state.as_deref(),
            to_state: transition.to_state.as_deref(),
            actor: transition.actor.as_ref(),
        })
        .collect()
}

fn history_error_reason(error: SourceError) -> String {
    match error {
        SourceError::Authentication => {
            "Linear refused the OAuth token (HTTP 401 / AUTHENTICATION_ERROR) while reading issue history."
                .to_owned()
        }
        SourceError::ScopeDenied => {
            "Linear returned HTTP 403 / FORBIDDEN while reading issue history; grant the read scope."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Linear rate-limited (HTTP 429 / RATELIMITED) the issue history query beyond the retry budget."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "Linear issue history or attachment pagination stopped early or returned an invalid cursor."
                .to_owned()
        }
        SourceError::InvalidResponse => {
            "Linear returned an unreadable issue history GraphQL response or GraphQL errors."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Linear could not be reached while reading issue state history.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Linear returned an issue history response, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

/// Linear copy for a change compared with its assignee rather than its creator.
const LINEAR_ASSIGNEE_WORKFLOW_COPY: WorkflowCopy = WorkflowCopy {
    requester_noun: "assignee",
    self_approved_by: "the issue assignee",
    ..LINEAR_WORKFLOW_COPY
};

/// Walk backwards from the listing. Each change must end where the next one starts: one Linear entry
/// can hold a state change and an assignment, so a gap may hide the entry that recorded the
/// implementation.
fn verified_assignments<'a>(
    ticket: &'a ObservedTicket,
    approved: &BTreeSet<String>,
    implemented: &BTreeSet<String>,
    observed_at: DateTime<Utc>,
) -> Result<&'a [AssignmentChange], SourceError> {
    let HistoryFetch::Ok {
        transitions,
        assignments: Some(changes),
    } = &ticket.history
    else {
        return Err(SourceError::PaginationGap);
    };
    let checked_id = |actor: Option<&'a Actor>| match actor {
        Some(actor) => trimmed_actor_id(Some(actor))
            .map(Some)
            .ok_or(SourceError::InvalidResponse),
        None => Ok(None),
    };
    let mut expected = checked_id(ticket.assignee.as_ref())?;
    let mut later = None;
    for change in changes.iter().rev() {
        let from = checked_id(change.from.as_ref())?;
        let to = checked_id(change.to.as_ref())?;
        if to != expected
            || from == to
            || later.is_some_and(|time| change.created_at >= time)
            || change.created_at > observed_at
            || ticket
                .created_at
                .is_some_and(|created| change.created_at < created)
        {
            return Err(SourceError::PaginationGap);
        }
        expected = from;
        later = Some(change.created_at);
    }
    for transition in transitions {
        if transition.to_state.as_deref().is_some_and(|state| {
            let state = normalize_token(state);
            approved.contains(&state) || implemented.contains(&state)
        }) && (transition.created_at > observed_at
            || ticket
                .created_at
                .is_some_and(|created| transition.created_at < created))
        {
            return Err(SourceError::PaginationGap);
        }
    }
    Ok(changes)
}

/// Whether an approval or implementation has the timestamp of a reassignment. Nothing then says who
/// held the issue at that moment, but no entry is missing.
fn has_assignment_tie(
    transitions: &[StateTransition],
    changes: &[AssignmentChange],
    approved: &BTreeSet<String>,
    implemented: &BTreeSet<String>,
) -> bool {
    transitions.iter().any(|transition| {
        transition.to_state.as_deref().is_some_and(|state| {
            let state = normalize_token(state);
            approved.contains(&state) || implemented.contains(&state)
        }) && changes
            .iter()
            .any(|change| change.created_at == transition.created_at)
    })
}

fn assignee_at<'a>(
    ticket: &'a ObservedTicket,
    changes: &'a [AssignmentChange],
    at: DateTime<Utc>,
) -> Option<&'a Actor> {
    match changes.get(changes.partition_point(|change| change.created_at <= at)) {
        Some(next) => next.from.as_ref(),
        None => ticket.assignee.as_ref(),
    }
}

const HISTORICAL_COPY: WorkflowCopy = WorkflowCopy {
    requester_noun: "assignee at approval or implementation (creator if unassigned)",
    self_approved_by: "the assignee at approval or implementation (creator if unassigned)",
    ..LINEAR_WORKFLOW_COPY
};

/// Whether an issue entered, or sits in, one of `target_states`: only such an issue is judged,
/// so only its pull request attachments are worth reading in full.
pub(crate) fn reaches_target(
    transitions: &[StateTransition],
    current_state: &str,
    target_states: &BTreeSet<String>,
) -> bool {
    has_target_state_or_transition(
        &workflow_transitions(transitions),
        current_state,
        target_states,
    )
}

/// The undecided result of an issue whose state or assignment history cannot be relied on.
fn unreadable_history(
    ticket: &ObservedTicket,
    emergency_label_matched: Option<String>,
    linked_pull_requests: Vec<LinkedPullRequest>,
    error: SourceError,
) -> TicketResult {
    TicketResult {
        identifier: ticket.identifier.clone(),
        issue_id: ticket.issue_id.clone(),
        team_key: ticket.team_key.clone(),
        labels: ticket.labels.clone(),
        title: ticket.title.clone(),
        current_state: ticket.current_state.clone(),
        requester: ticket.requester.clone(),
        assignee: ticket.assignee.clone(),
        approval_assignment: None,
        implementation_assignment: None,
        approver: None,
        approval_at: None,
        implemented_at: None,
        emergency_label_matched,
        retrospective_deadline: None,
        transitions: Vec::new(),
        linked_pull_requests,
        standing: TicketStanding::UnreadableHistory,
        reason: history_error_reason(error),
    }
}

struct DomainSpec<'a> {
    use_assignment_history: bool,
    domain: ApprovalDomain,
    team_keys: &'a [String],
    ticket_labels: &'a [String],
    approved_states: &'a [String],
    target_states: &'a [String],
    lookback_days: Option<u32>,
    emergency_label: Option<&'a str>,
    retrospective_approval_days: Option<u32>,
    missing_parameters: Vec<String>,
    has_overlap: bool,
    overlap_mode: OverlapCoverageMode,
}

enum EvaluatedCounts {
    Change {
        judged: JudgedInputs,
        tickets_retrospectively_approved: Vec<String>,
        runtime_missing_parameters: Vec<String>,
    },
    Access {
        judged: AccessJudgedInputs,
    },
}

impl EvaluatedCounts {
    fn new(domain: ApprovalDomain) -> Self {
        match domain {
            ApprovalDomain::Change => Self::Change {
                judged: JudgedInputs {
                    judged: true,
                    ..JudgedInputs::default()
                },
                tickets_retrospectively_approved: Vec::new(),
                runtime_missing_parameters: Vec::new(),
            },
            ApprovalDomain::AccessRequest => Self::Access {
                judged: AccessJudgedInputs {
                    judged: true,
                    ..AccessJudgedInputs::default()
                },
            },
        }
    }

    fn record_undecided(&mut self) -> Result<(), ReplayError> {
        match self {
            Self::Change { judged, .. } => {
                checked_inc(&mut judged.sampled_tickets)?;
                checked_inc(&mut judged.undecided)?;
            }
            Self::Access { judged } => {
                checked_inc(&mut judged.sampled_tickets)?;
                checked_inc(&mut judged.undecided)?;
            }
        }
        Ok(())
    }

    fn record_cycle(
        &mut self,
        identifier: &str,
        outcome: &CycleOutcome<Actor>,
        tickets_without_approval: &mut Vec<String>,
    ) -> Result<TicketStanding, ReplayError> {
        match self {
            Self::Change {
                judged,
                tickets_retrospectively_approved,
                ..
            } => {
                checked_inc(&mut judged.sampled_tickets)?;
                match outcome.standing {
                    SharedStanding::Approved => checked_inc(&mut judged.approved)?,
                    SharedStanding::RetrospectivelyApproved => {
                        checked_inc(&mut judged.retrospectively_approved)?;
                        tickets_retrospectively_approved.push(identifier.to_owned());
                    }
                    SharedStanding::SelfApproved => {
                        checked_inc(&mut judged.self_approved)?;
                        tickets_without_approval.push(identifier.to_owned());
                    }
                    SharedStanding::Unapproved => {
                        checked_inc(&mut judged.unapproved)?;
                        tickets_without_approval.push(identifier.to_owned());
                    }
                    SharedStanding::ApprovedAfterImplementation => {
                        checked_inc(&mut judged.approved_after_implementation)?;
                        tickets_without_approval.push(identifier.to_owned());
                    }
                    SharedStanding::EmergencyApprovalPending => {
                        checked_inc(&mut judged.emergency_pending)?;
                    }
                    SharedStanding::UnreadableHistory
                    | SharedStanding::ApproverIdentityMissing
                    | SharedStanding::SettingNotSet => {
                        checked_inc(&mut judged.undecided)?;
                    }
                    SharedStanding::ApprovedAfterGrant => return Err(ReplayError::Diverged),
                }
            }
            Self::Access { judged } => {
                checked_inc(&mut judged.sampled_tickets)?;
                match outcome.standing {
                    SharedStanding::Approved => checked_inc(&mut judged.approved)?,
                    SharedStanding::SelfApproved => {
                        checked_inc(&mut judged.self_approved)?;
                        tickets_without_approval.push(identifier.to_owned());
                    }
                    SharedStanding::Unapproved => {
                        checked_inc(&mut judged.unapproved)?;
                        tickets_without_approval.push(identifier.to_owned());
                    }
                    SharedStanding::ApprovedAfterGrant => {
                        checked_inc(&mut judged.approved_after_grant)?;
                        tickets_without_approval.push(identifier.to_owned());
                    }
                    SharedStanding::UnreadableHistory | SharedStanding::ApproverIdentityMissing => {
                        checked_inc(&mut judged.undecided)?;
                    }
                    SharedStanding::RetrospectivelyApproved
                    | SharedStanding::ApprovedAfterImplementation
                    | SharedStanding::EmergencyApprovalPending
                    | SharedStanding::SettingNotSet => return Err(ReplayError::Diverged),
                }
            }
        }
        Ok(TicketStanding::from(outcome.standing))
    }
}

struct DomainEvaluation {
    coverage: Coverage,
    counts: EvaluatedCounts,
    tickets: Vec<TicketResult>,
    tickets_without_approval: Vec<String>,
}

fn evaluate_domain(
    inputs: &Inputs,
    spec: DomainSpec<'_>,
) -> Result<Result<DomainEvaluation, Assessment>, ReplayError> {
    if !spec.missing_parameters.is_empty() || spec.has_overlap {
        let observed_any = !inputs.tickets.is_empty();
        let coverage = settings_block_coverage(
            observed_any,
            inputs.listing_error.map(coverage_reason),
            !spec.missing_parameters.is_empty(),
            spec.has_overlap,
            spec.overlap_mode,
        );
        return Ok(Err(Assessment::empty(&coverage, spec.missing_parameters)));
    }

    if let Some(error) = inputs.listing_error
        && inputs.tickets.is_empty()
    {
        let coverage = Coverage::interrupted(false, coverage_reason(error));
        return Ok(Err(Assessment::empty(&coverage, Vec::new())));
    }

    let lookback_days = spec.lookback_days.ok_or(ReplayError::CountOverflow)?;
    let window = Duration::try_days(i64::from(lookback_days)).ok_or(ReplayError::CountOverflow)?;
    let standard_window_start = inputs
        .observed_at
        .checked_sub_signed(window)
        .ok_or(ReplayError::CountOverflow)?;

    let team_set: BTreeSet<String> = spec.team_keys.iter().cloned().collect();
    let label_set: BTreeSet<String> = spec.ticket_labels.iter().cloned().collect();
    let approved_set: BTreeSet<String> = spec.approved_states.iter().cloned().collect();
    let target_set: BTreeSet<String> = spec.target_states.iter().cloned().collect();

    let mut coverage = match inputs.listing_error {
        Some(error) => Coverage::interrupted(true, coverage_reason(error)),
        None => Coverage::complete(),
    };

    let include_attachments = spec.domain == ApprovalDomain::Change;
    let missing_ts_reason = match spec.domain {
        ApprovalDomain::Change => {
            "Issue is in an implemented state but lacks a state transition, completedAt, and createdAt timestamp."
        }
        ApprovalDomain::AccessRequest => {
            "Issue is in an access-granted state but lacks a state transition, completedAt, and createdAt timestamp."
        }
    };
    let future_ts_reason = match spec.domain {
        ApprovalDomain::Change => {
            "Issue implementation timestamp is after the run observation time (clock anomaly)."
        }
        ApprovalDomain::AccessRequest => {
            "Issue access-granted timestamp is after the run observation time (clock anomaly)."
        }
    };

    let mut counts = EvaluatedCounts::new(spec.domain);
    let mut ticket_results: Vec<TicketResult> = Vec::new();
    let mut tickets_without_approval: Vec<String> = Vec::new();

    for ticket in deduplicated_tickets(&inputs.tickets) {
        if !team_set.contains(&normalize_token(&ticket.team_key)) {
            continue;
        }
        if !label_set.is_empty()
            && !ticket
                .labels
                .iter()
                .any(|label| label_set.contains(&normalize_token(label)))
        {
            continue;
        }

        let (emergency_label_matched, emergency_policy) = resolve_emergency_policy(
            &ticket.labels,
            spec.emergency_label,
            spec.retrospective_approval_days,
            inputs.observed_at,
            spec.domain,
        )?;

        let (linked_pull_requests, attachments_error) = if include_attachments {
            match &ticket.attachments {
                AttachmentsFetch::Ok { links } => (links.clone(), None),
                AttachmentsFetch::NotRequested => (Vec::new(), None),
                AttachmentsFetch::Error { error } => (Vec::new(), Some(*error)),
            }
        } else {
            (Vec::new(), None)
        };

        let history = match &ticket.history {
            HistoryFetch::Error { error } => Err(*error),
            HistoryFetch::Ok { transitions, .. } => {
                let changes = if spec.use_assignment_history {
                    verified_assignments(ticket, &approved_set, &target_set, inputs.observed_at)
                } else {
                    Ok(&[][..])
                };
                changes.map(|changes| (transitions, changes))
            }
        };
        let (transitions, changes) = match history {
            Ok((transitions, changes)) => {
                let mut sorted = transitions.clone();
                sorted.sort_by(|a, b| {
                    (a.created_at, &a.from_state, &a.to_state).cmp(&(
                        b.created_at,
                        &b.from_state,
                        &b.to_state,
                    ))
                });
                (sorted, changes)
            }
            Err(error) => {
                coverage = coverage.and(true, coverage_reason(error));
                if let Some(att_error) = attachments_error {
                    coverage = coverage.and(true, coverage_reason(att_error));
                }
                counts.record_undecided()?;
                ticket_results.push(unreadable_history(
                    ticket,
                    emergency_label_matched,
                    linked_pull_requests,
                    error,
                ));
                continue;
            }
        };

        let borrowed_transitions = workflow_transitions(&transitions);
        if !has_target_state_or_transition(
            &borrowed_transitions,
            &ticket.current_state,
            &target_set,
        ) {
            continue;
        }

        let Some(entries) = target_state_entries(
            &borrowed_transitions,
            &ticket.current_state,
            ticket.completed_at,
            ticket.created_at,
            &target_set,
        )
        .filter(|entries| !entries.is_empty()) else {
            coverage = coverage.and(true, CoverageReason::NotStated);
            if let Some(att_error) = attachments_error {
                coverage = coverage.and(true, coverage_reason(att_error));
            }
            counts.record_undecided()?;
            ticket_results.push(TicketResult {
                identifier: ticket.identifier.clone(),
                issue_id: ticket.issue_id.clone(),
                team_key: ticket.team_key.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_state: ticket.current_state.clone(),
                requester: ticket.requester.clone(),
                assignee: ticket.assignee.clone(),
                approval_assignment: None,
                implementation_assignment: None,
                approver: None,
                approval_at: None,
                implemented_at: None,
                emergency_label_matched,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::UnreadableHistory,
                reason: missing_ts_reason.to_owned(),
            });
            continue;
        };

        if let Some(&future_ts) = entries.iter().find(|&&ts| ts > inputs.observed_at) {
            coverage = coverage.and(true, CoverageReason::Contradictory);
            if let Some(att_error) = attachments_error {
                coverage = coverage.and(true, coverage_reason(att_error));
            }
            counts.record_undecided()?;
            ticket_results.push(TicketResult {
                identifier: ticket.identifier.clone(),
                issue_id: ticket.issue_id.clone(),
                team_key: ticket.team_key.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_state: ticket.current_state.clone(),
                requester: ticket.requester.clone(),
                assignee: ticket.assignee.clone(),
                approval_assignment: None,
                implementation_assignment: None,
                approver: None,
                approval_at: None,
                implemented_at: Some(future_ts),
                emergency_label_matched,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::UnreadableHistory,
                reason: future_ts_reason.to_owned(),
            });
            continue;
        }

        let candidate_window_start =
            emergency_policy.candidate_window_start(standard_window_start)?;
        let Some(first_candidate_idx) = entries.iter().position(|&ts| ts >= candidate_window_start)
        else {
            continue;
        };

        // Only a judged issue needs to know who held it. A tie does not matter for one that was left
        // out above, because it is not implemented yet or was implemented before the window.
        if has_assignment_tie(&transitions, changes, &approved_set, &target_set) {
            let error = SourceError::PaginationGap;
            coverage = coverage.and(true, coverage_reason(error));
            if let Some(att_error) = attachments_error {
                coverage = coverage.and(true, coverage_reason(att_error));
            }
            counts.record_undecided()?;
            ticket_results.push(unreadable_history(
                ticket,
                emergency_label_matched,
                linked_pull_requests,
                error,
            ));
            continue;
        }

        let creator = trimmed_actor_id(ticket.requester.as_ref());
        let current = trimmed_actor_id(ticket.assignee.as_ref());
        let (separated_from, copy) = if spec.domain == ApprovalDomain::AccessRequest {
            (creator, &LINEAR_WORKFLOW_COPY)
        } else if spec.use_assignment_history {
            (creator, &HISTORICAL_COPY)
        } else if current.is_some() {
            (current, &LINEAR_ASSIGNEE_WORKFLOW_COPY)
        } else {
            (creator, &LINEAR_WORKFLOW_COPY)
        };
        if separated_from.is_none()
            && (!spec.use_assignment_history || (current.is_none() && changes.is_empty()))
        {
            if let Some(att_error) = attachments_error {
                coverage = coverage.and(true, coverage_reason(att_error));
            }
            counts.record_undecided()?;
            ticket_results.push(TicketResult {
                identifier: ticket.identifier.clone(),
                issue_id: ticket.issue_id.clone(),
                team_key: ticket.team_key.clone(),
                labels: ticket.labels.clone(),
                title: ticket.title.clone(),
                current_state: ticket.current_state.clone(),
                requester: ticket.requester.clone(),
                assignee: ticket.assignee.clone(),
                approval_assignment: None,
                implementation_assignment: None,
                approver: None,
                approval_at: None,
                implemented_at: Some(entries[first_candidate_idx]),
                emergency_label_matched,
                retrospective_deadline: None,
                transitions,
                linked_pull_requests,
                standing: TicketStanding::MissingRequester,
                reason: "Issue lacks a creator id, so separation of duties cannot be verified."
                    .to_owned(),
            });
            continue;
        };

        // Evaluate and filter extended-window emergency cycles BEFORE recording sampled_tickets or
        // attachment coverage so old pre-approved issues dropped from the extended window leave
        // zero side effects.
        let Some(outcome) = evaluate_workflow_cycles(&WorkflowCycleInput {
            transitions: &borrowed_transitions,
            approved_states: &approved_set,
            requester_at: &|at| {
                if spec.use_assignment_history {
                    if changes
                        .binary_search_by_key(&at, |change| change.created_at)
                        .is_ok()
                    {
                        return None;
                    }
                    trimmed_actor_id(assignee_at(ticket, changes, at)).or(creator)
                } else {
                    separated_from
                }
            },
            entries: &entries,
            first_candidate_idx,
            standard_window_start,
            emergency: emergency_policy,
            domain: spec.domain,
            copy,
        })?
        else {
            continue;
        };

        if let Some(att_error) = attachments_error {
            coverage = coverage.and(true, coverage_reason(att_error));
        }

        if let (
            EvaluatedCounts::Change {
                runtime_missing_parameters,
                ..
            },
            Some(missing_key),
        ) = (&mut counts, outcome.missing_parameter)
        {
            coverage = coverage.and(true, CoverageReason::SettingNotSet);
            push_unique(runtime_missing_parameters, missing_key);
        }

        let standing =
            counts.record_cycle(&ticket.identifier, &outcome, &mut tickets_without_approval)?;

        ticket_results.push(TicketResult {
            identifier: ticket.identifier.clone(),
            issue_id: ticket.issue_id.clone(),
            team_key: ticket.team_key.clone(),
            labels: ticket.labels.clone(),
            title: ticket.title.clone(),
            current_state: ticket.current_state.clone(),
            requester: ticket.requester.clone(),
            implementation_assignment: spec.use_assignment_history.then(|| ApprovalAssignment {
                assignee: assignee_at(ticket, changes, outcome.implemented_at).cloned(),
            }),
            approval_assignment: outcome
                .approval_at
                .filter(|_| spec.use_assignment_history)
                .map(|at| ApprovalAssignment {
                    assignee: assignee_at(ticket, changes, at).cloned(),
                }),
            assignee: ticket.assignee.clone(),
            approver: outcome.approver,
            approval_at: outcome.approval_at,
            implemented_at: Some(outcome.implemented_at),
            emergency_label_matched,
            retrospective_deadline: outcome.retrospective_deadline,
            transitions,
            linked_pull_requests,
            standing,
            reason: outcome.reason,
        });
    }

    tickets_without_approval.sort();
    tickets_without_approval.dedup();
    if let EvaluatedCounts::Change {
        tickets_retrospectively_approved,
        ..
    } = &mut counts
    {
        tickets_retrospectively_approved.sort();
        tickets_retrospectively_approved.dedup();
    }

    Ok(Ok(DomainEvaluation {
        coverage,
        counts,
        tickets: ticket_results,
        tickets_without_approval,
    }))
}

pub(crate) fn fallback_assessment() -> Assessment {
    let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
    Assessment::empty(&coverage, Vec::new())
}

pub(crate) fn evaluate_checked(
    inputs: &Inputs,
    parameters: &Parameters,
    overlap_mode: OverlapCoverageMode,
    use_assignment_history: bool,
) -> Result<(Assessment, JudgedInputs), ReplayError> {
    let normalized = parameters.normalized();
    let missing_parameters: Vec<String> = normalized
        .blocking_keys()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let has_overlap = !normalized.overlapping_states().is_empty();

    let eval = match evaluate_domain(
        inputs,
        DomainSpec {
            domain: ApprovalDomain::Change,
            use_assignment_history,
            team_keys: normalized.team_keys.as_deref().unwrap_or(&[]),
            ticket_labels: normalized.ticket_labels.as_deref().unwrap_or(&[]),
            approved_states: normalized.approved_states.as_deref().unwrap_or(&[]),
            target_states: normalized.implemented_states.as_deref().unwrap_or(&[]),
            lookback_days: normalized.lookback_days,
            emergency_label: normalized.emergency_label.as_deref(),
            retrospective_approval_days: normalized.retrospective_approval_days,
            missing_parameters,
            has_overlap,
            overlap_mode,
        },
    )? {
        Ok(eval) => eval,
        Err(early_assessment) => return Ok((early_assessment, JudgedInputs::default())),
    };

    let EvaluatedCounts::Change {
        judged,
        tickets_retrospectively_approved,
        runtime_missing_parameters,
    } = eval.counts
    else {
        return Err(ReplayError::Diverged);
    };

    let evaluated = judged
        .outcome(&normalized)
        .ok_or(ReplayError::CountOverflow)?;
    let settled = settle(&eval.coverage, evaluated);

    Ok((
        Assessment {
            outcome: Outcome::from_contract(settled),
            coverage: eval.coverage.state(),
            coverage_reasons: eval.coverage.reasons().to_vec(),
            missing_parameters: runtime_missing_parameters,
            sampled_tickets: judged.sampled_tickets,
            approved: judged.approved,
            retrospectively_approved: judged.retrospectively_approved,
            self_approved: judged.self_approved,
            unapproved: judged.unapproved,
            approved_after_implementation: judged.approved_after_implementation,
            approved_after_grant: 0,
            emergency_pending: judged.emergency_pending,
            undecided: judged.undecided,
            tickets: eval.tickets,
            tickets_without_approval: eval.tickets_without_approval,
            tickets_retrospectively_approved,
        },
        judged,
    ))
}

pub(crate) fn evaluate_access_checked(
    inputs: &Inputs,
    parameters: &AccessParameters,
) -> Result<(Assessment, AccessJudgedInputs), ReplayError> {
    let normalized = parameters.normalized();
    let missing_parameters: Vec<String> = normalized
        .blocking_keys()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let has_overlap = !normalized.overlapping_states().is_empty();

    let eval = match evaluate_domain(
        inputs,
        DomainSpec {
            domain: ApprovalDomain::AccessRequest,
            use_assignment_history: false,
            team_keys: normalized.team_keys.as_deref().unwrap_or(&[]),
            ticket_labels: normalized.ticket_labels.as_deref().unwrap_or(&[]),
            approved_states: normalized.approved_states.as_deref().unwrap_or(&[]),
            target_states: normalized.granted_states.as_deref().unwrap_or(&[]),
            lookback_days: normalized.lookback_days,
            emergency_label: None,
            retrospective_approval_days: None,
            missing_parameters,
            has_overlap,
            overlap_mode: OverlapCoverageMode::OverlappingSettings,
        },
    )? {
        Ok(eval) => eval,
        Err(early_assessment) => return Ok((early_assessment, AccessJudgedInputs::default())),
    };

    let EvaluatedCounts::Access { judged } = eval.counts else {
        return Err(ReplayError::Diverged);
    };

    let evaluated = judged
        .outcome(&normalized)
        .ok_or(ReplayError::CountOverflow)?;
    let settled = settle(&eval.coverage, evaluated);

    Ok((
        Assessment {
            outcome: Outcome::from_contract(settled),
            coverage: eval.coverage.state(),
            coverage_reasons: eval.coverage.reasons().to_vec(),
            missing_parameters: Vec::new(),
            sampled_tickets: judged.sampled_tickets,
            approved: judged.approved,
            retrospectively_approved: 0,
            self_approved: judged.self_approved,
            unapproved: judged.unapproved,
            approved_after_implementation: 0,
            approved_after_grant: judged.approved_after_grant,
            emergency_pending: 0,
            undecided: judged.undecided,
            tickets: eval.tickets,
            tickets_without_approval: eval.tickets_without_approval,
            tickets_retrospectively_approved: Vec::new(),
        },
        judged,
    ))
}

/// Evaluates change-approval `inputs` under `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let parameters = Parameters::from_settings(settings);
    evaluate_checked(
        inputs,
        &parameters,
        OverlapCoverageMode::OverlappingSettings,
        true,
    )
    .map(|(assessment, _)| assessment)
    .unwrap_or_else(|_| fallback_assessment())
}

/// Evaluates access-request `inputs` under `settings`.
pub fn assess_access(inputs: &Inputs, settings: &Settings) -> Assessment {
    let parameters = AccessParameters::from_settings(settings);
    evaluate_access_checked(inputs, &parameters)
        .map(|(assessment, _)| assessment)
        .unwrap_or_else(|_| fallback_assessment())
}
