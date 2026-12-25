//! Unified Jira Cloud + JSM ticket evaluation engine shared across change-approval and
//! access-request-approval checks.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};

use super::{
    catalog::{ACCESS_APPROVED_STATUSES, APPROVED_STATUSES},
    jsm::{JsmCycleInput, evaluate_jsm_cycles},
    types::{
        AccessJudgedInputs, AccessParameters, Actor, ApprovalFetch, ApprovalRule, Assessment,
        ChangelogFetch, Inputs, JudgedInputs, LinkedPullRequest, ObservedTicket, Outcome,
        Parameters, RemoteLinksFetch, ReplayError, SourceError, StatusTransition, TicketResult,
        TicketStanding, coverage_reason,
    },
};
use crate::{
    connector_contract::{Coverage, CoverageReason, settle},
    test_settings::Settings,
    ticketing_approval::{
        self, ApprovalDomain, EmergencyPolicy, JIRA_WORKFLOW_COPY, OverlapCoverageMode,
        WorkflowCycleInput, WorkflowTransition, checked_inc, normalize_token, push_unique,
        trimmed_actor_id,
    },
};

/// Returns true when the ticket has at least one target-status entry at or after
/// `fetch_window_start` (or any entry if `fetch_window_start` is `None`). Used by collection to
/// decide whether to fetch JSM approvals and remote links.
pub(crate) fn has_implementation_entry_since(
    transitions: &[StatusTransition],
    current_status: &str,
    created_at: Option<DateTime<Utc>>,
    implemented_statuses: &BTreeSet<String>,
    fetch_window_start: Option<DateTime<Utc>>,
) -> bool {
    let workflow_transitions: Vec<WorkflowTransition<'_, Actor>> = transitions
        .iter()
        .map(StatusTransition::as_workflow_transition)
        .collect();
    ticketing_approval::has_target_entry_since(
        &workflow_transitions,
        current_status,
        None,
        created_at,
        implemented_statuses,
        fetch_window_start,
    )
}

pub(super) fn deduplicated_tickets(tickets: &[ObservedTicket]) -> Vec<&ObservedTicket> {
    let mut by_id: BTreeMap<&str, &ObservedTicket> = BTreeMap::new();
    for ticket in tickets {
        let id_key = if ticket.issue_id.trim().is_empty() {
            ticket.key.as_str()
        } else {
            ticket.issue_id.as_str()
        };
        by_id.insert(id_key, ticket);
    }
    let mut list: Vec<&ObservedTicket> = by_id.into_values().collect();
    list.sort_by(|a, b| (&a.key, &a.issue_id).cmp(&(&b.key, &b.issue_id)));
    list
}

fn approval_error_reason(error: SourceError) -> String {
    match error {
        SourceError::Authentication => {
            "Jira Cloud refused the token (HTTP 401) while reading JSM approvals.".to_owned()
        }
        SourceError::ScopeDenied => {
            "Jira Cloud returned HTTP 403 while reading JSM approvals; grant read:servicedesk-request."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Jira Cloud rate-limited (HTTP 429) the JSM approval request beyond the retry budget."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "JSM approval pagination stopped early or returned inconsistent page metadata."
                .to_owned()
        }
        SourceError::InvalidResponse => {
            "JSM approval response was unreadable or carried an unrecognized finalDecision."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Jira Service Management could not be reached or could not access approval records for this ticket."
                .to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Jira Service Management returned an approval response, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

fn changelog_error_reason(error: SourceError) -> String {
    match error {
        SourceError::Authentication => {
            "Jira Cloud refused the token (HTTP 401) while reading issue status history.".to_owned()
        }
        SourceError::ScopeDenied => {
            "Jira Cloud returned HTTP 403 while reading issue status history; grant read:jira-work."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Jira Cloud rate-limited (HTTP 429) the issue changelog request beyond the retry budget."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "Issue changelog pagination stopped early or returned inconsistent totals.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Issue changelog response was malformed or carried an unreadable status timestamp."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Jira Cloud could not be reached or could not access status history for this issue."
                .to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Jira Cloud returned an issue changelog response, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

fn apply_remote_links(
    remote_links: &RemoteLinksFetch,
    coverage: Coverage,
    require_fetched: bool,
) -> (Vec<LinkedPullRequest>, Coverage, bool) {
    match remote_links {
        RemoteLinksFetch::Ok { links } => (links.clone(), coverage, false),
        RemoteLinksFetch::NotRequested if require_fetched => (
            Vec::new(),
            coverage.and(true, CoverageReason::SourceUnavailable),
            false,
        ),
        RemoteLinksFetch::NotRequested => (Vec::new(), coverage, false),
        RemoteLinksFetch::IssueLinkingDisabled => (Vec::new(), coverage, true),
        RemoteLinksFetch::Error { error } => (
            Vec::new(),
            coverage.and(true, coverage_reason(*error)),
            false,
        ),
    }
}

struct DomainSpec<'a> {
    domain: ApprovalDomain,
    project_keys: Option<&'a [String]>,
    issue_types: Option<&'a [String]>,
    approved_statuses: Option<&'a [String]>,
    target_statuses: Option<&'a [String]>,
    lookback_days: Option<u32>,
    emergency_label: Option<&'a str>,
    retrospective_approval_days: Option<u32>,
    has_approved_statuses: bool,
    missing_parameters: Vec<String>,
    has_overlap: bool,
    approved_statuses_key: &'static str,
    require_remote_links: bool,
    overlap_mode: OverlapCoverageMode,
}

#[derive(Default)]
struct DomainCounts {
    judged: bool,
    sampled_tickets: u32,
    approved: u32,
    retrospectively_approved: u32,
    self_approved: u32,
    unapproved: u32,
    approved_after_implementation: u32,
    approved_after_grant: u32,
    emergency_pending: u32,
    undecided: u32,
    jsm_approval_tickets: u32,
    workflow_transition_tickets: u32,
}

impl DomainCounts {
    fn record_approval_rule(&mut self, rule: Option<ApprovalRule>) -> Result<(), ReplayError> {
        match rule {
            Some(ApprovalRule::JsmApprovalRecord) => checked_inc(&mut self.jsm_approval_tickets)?,
            Some(ApprovalRule::WorkflowStatusTransition) => {
                checked_inc(&mut self.workflow_transition_tickets)?;
            }
            None => {}
        }
        Ok(())
    }

    fn into_change_judged(self) -> JudgedInputs {
        debug_assert_eq!(self.approved_after_grant, 0);
        JudgedInputs {
            judged: self.judged,
            sampled_tickets: self.sampled_tickets,
            approved: self.approved,
            retrospectively_approved: self.retrospectively_approved,
            self_approved: self.self_approved,
            unapproved: self.unapproved,
            approved_after_implementation: self.approved_after_implementation,
            emergency_pending: self.emergency_pending,
            undecided: self.undecided,
            jsm_approval_tickets: self.jsm_approval_tickets,
            workflow_transition_tickets: self.workflow_transition_tickets,
        }
    }

    fn into_access_judged(self) -> AccessJudgedInputs {
        debug_assert_eq!(self.retrospectively_approved, 0);
        debug_assert_eq!(self.approved_after_implementation, 0);
        debug_assert_eq!(self.emergency_pending, 0);
        AccessJudgedInputs {
            judged: self.judged,
            sampled_tickets: self.sampled_tickets,
            approved: self.approved,
            self_approved: self.self_approved,
            unapproved: self.unapproved,
            approved_after_grant: self.approved_after_grant,
            undecided: self.undecided,
            jsm_approval_tickets: self.jsm_approval_tickets,
            workflow_transition_tickets: self.workflow_transition_tickets,
        }
    }
}

struct EvaluatedTicket {
    standing: TicketStanding,
    approver: Option<Actor>,
    approval_at: Option<DateTime<Utc>>,
    implemented_at: DateTime<Utc>,
    retrospective_deadline: Option<DateTime<Utc>>,
    coverage_gap: Option<CoverageReason>,
    missing_parameter: Option<&'static str>,
    reason: String,
}

struct TicketCycleContext<'a> {
    ticket: &'a ObservedTicket,
    approval_rule: Option<ApprovalRule>,
    workflow_transitions: &'a [WorkflowTransition<'a, Actor>],
    approved_set: &'a BTreeSet<String>,
    target_set: &'a BTreeSet<String>,
    entries: &'a [DateTime<Utc>],
    first_candidate_idx: usize,
    standard_window_start: DateTime<Utc>,
    emergency_policy: EmergencyPolicy<'a>,
    spec: &'a DomainSpec<'a>,
}

fn evaluate_ticket_cycles(
    ctx: &TicketCycleContext<'_>,
) -> Result<Option<EvaluatedTicket>, ReplayError> {
    let default_target_at = ctx.entries[ctx.first_candidate_idx];
    let Some(requester_id) = trimmed_actor_id(ctx.ticket.requester.as_ref()) else {
        return Ok(Some(EvaluatedTicket {
            standing: TicketStanding::MissingRequester,
            approver: None,
            approval_at: None,
            implemented_at: default_target_at,
            retrospective_deadline: None,
            coverage_gap: None,
            missing_parameter: None,
            reason: "Ticket lacks a requester accountId (reporter or creator), so separation of duties cannot be verified."
                .to_owned(),
        }));
    };

    match ctx.approval_rule {
        Some(ApprovalRule::JsmApprovalRecord) => match &ctx.ticket.approvals {
            ApprovalFetch::Ok { records } => {
                let Some(evaluated) = evaluate_jsm_cycles(&JsmCycleInput {
                    records,
                    transitions: ctx.workflow_transitions,
                    target_statuses: ctx.target_set,
                    requester_id,
                    entries: ctx.entries,
                    first_candidate_idx: ctx.first_candidate_idx,
                    standard_window_start: ctx.standard_window_start,
                    emergency: ctx.emergency_policy,
                    domain: ctx.spec.domain,
                })?
                else {
                    return Ok(None);
                };
                let standing = TicketStanding::from_shared(evaluated.standing);
                let coverage_gap = (standing == TicketStanding::UnreadableHistory)
                    .then_some(CoverageReason::NotStated);
                Ok(Some(EvaluatedTicket {
                    standing,
                    approver: evaluated.approver,
                    approval_at: evaluated.approval_at,
                    implemented_at: evaluated.implemented_at,
                    retrospective_deadline: evaluated.retrospective_deadline,
                    coverage_gap,
                    missing_parameter: evaluated.missing_parameter,
                    reason: evaluated.reason,
                }))
            }
            ApprovalFetch::NotServiceDeskRequest => Ok(Some(EvaluatedTicket {
                standing: TicketStanding::ApprovalRecordUnavailable,
                approver: None,
                approval_at: None,
                implemented_at: default_target_at,
                retrospective_deadline: None,
                coverage_gap: Some(CoverageReason::SourceUnavailable),
                missing_parameter: None,
                reason: "Jira Service Management returned HTTP 404 for this ticket's approval record (not a JSM customer request or the site's JSM plan does not expose /approval)."
                    .to_owned(),
            })),
            ApprovalFetch::Error { error } => Ok(Some(EvaluatedTicket {
                standing: TicketStanding::UnreadableApproval,
                approver: None,
                approval_at: None,
                implemented_at: default_target_at,
                retrospective_deadline: None,
                coverage_gap: Some(coverage_reason(*error)),
                missing_parameter: None,
                reason: approval_error_reason(*error),
            })),
            ApprovalFetch::NotRequested => Ok(Some(EvaluatedTicket {
                standing: TicketStanding::UnreadableApproval,
                approver: None,
                approval_at: None,
                implemented_at: default_target_at,
                retrospective_deadline: None,
                coverage_gap: Some(CoverageReason::SourceUnavailable),
                missing_parameter: None,
                reason: "Jira Service Management approval records were not collected for this ticket."
                    .to_owned(),
            })),
        },
        Some(ApprovalRule::WorkflowStatusTransition) => {
            if !ctx.spec.has_approved_statuses {
                Ok(Some(EvaluatedTicket {
                    standing: TicketStanding::SettingNotSet,
                    approver: None,
                    approval_at: None,
                    implemented_at: default_target_at,
                    retrospective_deadline: None,
                    coverage_gap: None,
                    missing_parameter: Some(ctx.spec.approved_statuses_key),
                    reason: "Approved statuses (approved_statuses) is not set; non-Service Management projects require approved_statuses to verify workflow-transition approvals."
                        .to_owned(),
                }))
            } else {
                let Some(evaluated) = ticketing_approval::evaluate_workflow_cycles(
                    &WorkflowCycleInput {
                        transitions: ctx.workflow_transitions,
                        approved_states: ctx.approved_set,
                        requester_at: &|_| Some(requester_id),
                        entries: ctx.entries,
                        first_candidate_idx: ctx.first_candidate_idx,
                        standard_window_start: ctx.standard_window_start,
                        emergency: ctx.emergency_policy,
                        domain: ctx.spec.domain,
                        copy: &JIRA_WORKFLOW_COPY,
                    },
                )?
                else {
                    return Ok(None);
                };
                Ok(Some(EvaluatedTicket {
                    standing: TicketStanding::from_shared(evaluated.standing),
                    approver: evaluated.approver,
                    approval_at: evaluated.approval_at,
                    implemented_at: evaluated.implemented_at,
                    retrospective_deadline: evaluated.retrospective_deadline,
                    coverage_gap: None,
                    missing_parameter: evaluated.missing_parameter,
                    reason: evaluated.reason,
                }))
            }
        }
        None => Ok(Some(EvaluatedTicket {
            standing: TicketStanding::UnreadableApproval,
            approver: None,
            approval_at: None,
            implemented_at: default_target_at,
            retrospective_deadline: None,
            coverage_gap: Some(CoverageReason::NotStated),
            missing_parameter: None,
            reason: "Jira Cloud did not return projectTypeKey for this ticket, so the approval rule cannot be determined."
                .to_owned(),
        })),
    }
}

enum TicketAnalysis {
    Skip,
    MissingCreatedAt,
    FutureTimestamp(DateTime<Utc>),
    Evaluated(EvaluatedTicket),
}

struct DomainEvaluation {
    coverage: Coverage,
    missing_parameters: Vec<String>,
    issue_linking_disabled: bool,
    tickets: Vec<TicketResult>,
    tickets_without_approval: Vec<String>,
    tickets_retrospectively_approved: Vec<String>,
    counts: DomainCounts,
}

fn evaluate_domain(
    inputs: &Inputs,
    spec: &DomainSpec<'_>,
) -> Result<Result<DomainEvaluation, Assessment>, ReplayError> {
    if !spec.missing_parameters.is_empty() || spec.has_overlap {
        let observed_any = !inputs.tickets.is_empty();
        let coverage = ticketing_approval::settings_block_coverage(
            observed_any,
            inputs.listing_error.map(coverage_reason),
            !spec.missing_parameters.is_empty(),
            spec.has_overlap,
            spec.overlap_mode,
        );
        return Ok(Err(Assessment::empty(
            coverage,
            spec.missing_parameters.clone(),
        )));
    }

    if let Some(error) = inputs.listing_error
        && inputs.tickets.is_empty()
    {
        let coverage = Coverage::interrupted(false, coverage_reason(error));
        return Ok(Err(Assessment::empty(coverage, Vec::new())));
    }

    let standard_window_start =
        ticketing_approval::window_from_days(inputs.observed_at, spec.lookback_days)
            .ok_or(ReplayError::CountOverflow)?;

    let project_set: BTreeSet<String> = spec.project_keys.unwrap_or(&[]).iter().cloned().collect();
    let type_set: BTreeSet<String> = spec.issue_types.unwrap_or(&[]).iter().cloned().collect();
    let approved_set: BTreeSet<String> = spec
        .approved_statuses
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();
    let target_set: BTreeSet<String> = spec
        .target_statuses
        .unwrap_or(&[])
        .iter()
        .cloned()
        .collect();

    let mut coverage = match inputs.listing_error {
        Some(error) => Coverage::interrupted(true, coverage_reason(error)),
        None => Coverage::complete(),
    };
    if inputs
        .unseen_projects
        .iter()
        .any(|key| project_set.contains(&normalize_token(key)))
    {
        coverage = coverage.and(true, CoverageReason::MissingPermission);
    }
    if !inputs.unknown_names.is_empty() {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }
    if let Some(error) = inputs.names_unread {
        coverage = coverage.and(true, coverage_reason(error));
    }

    let mut counts = DomainCounts {
        judged: true,
        ..DomainCounts::default()
    };
    let mut ticket_results: Vec<TicketResult> = Vec::new();
    let mut tickets_without_approval: Vec<String> = Vec::new();
    let mut tickets_retrospectively_approved: Vec<String> = Vec::new();
    let mut runtime_missing_parameters: Vec<String> = Vec::new();
    let mut issue_linking_disabled = false;

    for ticket in deduplicated_tickets(&inputs.tickets) {
        if !project_set.contains(&normalize_token(&ticket.project_key)) {
            continue;
        }
        if !type_set.is_empty() && !type_set.contains(&normalize_token(&ticket.issue_type)) {
            continue;
        }

        let approval_rule = ticket.approval_rule();
        let (emergency_label_matched, emergency_policy) =
            ticketing_approval::resolve_emergency_policy(
                &ticket.labels,
                spec.emergency_label,
                spec.retrospective_approval_days,
                inputs.observed_at,
                spec.domain,
            )?;

        let transitions = match &ticket.changelog {
            ChangelogFetch::Ok { transitions } => {
                let mut sorted = transitions.clone();
                sorted.sort_by(|a, b| {
                    (a.created_at, &a.from_status, &a.to_status).cmp(&(
                        b.created_at,
                        &b.from_status,
                        &b.to_status,
                    ))
                });
                sorted
            }
            ChangelogFetch::Error { error } => {
                let linked_pull_requests = if spec.require_remote_links {
                    let (links, next, disabled) =
                        apply_remote_links(&ticket.remote_links, coverage, false);
                    issue_linking_disabled |= disabled;
                    coverage = next;
                    links
                } else {
                    Vec::new()
                };
                coverage = coverage.and(true, coverage_reason(*error));
                checked_inc(&mut counts.sampled_tickets)?;
                checked_inc(&mut counts.undecided)?;
                counts.record_approval_rule(approval_rule)?;
                ticket_results.push(TicketResult {
                    key: ticket.key.clone(),
                    issue_id: ticket.issue_id.clone(),
                    project_key: ticket.project_key.clone(),
                    issue_type: ticket.issue_type.clone(),
                    labels: ticket.labels.clone(),
                    title: ticket.title.clone(),
                    current_status: ticket.current_status.clone(),
                    approval_rule,
                    requester: ticket.requester.clone(),
                    approver: None,
                    approval_at: None,
                    implemented_at: None,
                    emergency_label_matched,
                    retrospective_deadline: None,
                    transitions: Vec::new(),
                    linked_pull_requests,
                    standing: TicketStanding::UnreadableHistory,
                    reason: changelog_error_reason(*error),
                });
                continue;
            }
        };

        let analysis = {
            let workflow_transitions: Vec<WorkflowTransition<'_, Actor>> = transitions
                .iter()
                .map(StatusTransition::as_workflow_transition)
                .collect();

            if !ticketing_approval::has_target_state_or_transition(
                &workflow_transitions,
                &ticket.current_status,
                &target_set,
            ) {
                TicketAnalysis::Skip
            } else if let Some(entries) = ticketing_approval::target_state_entries(
                &workflow_transitions,
                &ticket.current_status,
                None,
                ticket.created_at,
                &target_set,
            ) {
                if let Some(&future_ts) = entries.iter().find(|&&ts| ts > inputs.observed_at) {
                    TicketAnalysis::FutureTimestamp(future_ts)
                } else {
                    let candidate_window_start =
                        emergency_policy.candidate_window_start(standard_window_start)?;
                    if let Some(first_candidate_idx) =
                        entries.iter().position(|&ts| ts >= candidate_window_start)
                    {
                        match evaluate_ticket_cycles(&TicketCycleContext {
                            ticket,
                            approval_rule,
                            workflow_transitions: &workflow_transitions,
                            approved_set: &approved_set,
                            target_set: &target_set,
                            entries: &entries,
                            first_candidate_idx,
                            standard_window_start,
                            emergency_policy,
                            spec,
                        })? {
                            Some(evaluated) => TicketAnalysis::Evaluated(evaluated),
                            None => TicketAnalysis::Skip,
                        }
                    } else {
                        TicketAnalysis::Skip
                    }
                }
            } else {
                TicketAnalysis::MissingCreatedAt
            }
        };

        let EvaluatedTicket {
            standing,
            approver,
            approval_at,
            implemented_at,
            retrospective_deadline,
            coverage_gap,
            missing_parameter,
            reason,
        } = match analysis {
            TicketAnalysis::Skip => continue,
            TicketAnalysis::MissingCreatedAt => {
                let linked_pull_requests = if spec.require_remote_links {
                    let (links, next, disabled) =
                        apply_remote_links(&ticket.remote_links, coverage, false);
                    issue_linking_disabled |= disabled;
                    coverage = next;
                    links
                } else {
                    Vec::new()
                };
                coverage = coverage.and(true, CoverageReason::NotStated);
                checked_inc(&mut counts.sampled_tickets)?;
                checked_inc(&mut counts.undecided)?;
                counts.record_approval_rule(approval_rule)?;
                ticket_results.push(TicketResult {
                    key: ticket.key.clone(),
                    issue_id: ticket.issue_id.clone(),
                    project_key: ticket.project_key.clone(),
                    issue_type: ticket.issue_type.clone(),
                    labels: ticket.labels.clone(),
                    title: ticket.title.clone(),
                    current_status: ticket.current_status.clone(),
                    approval_rule,
                    requester: ticket.requester.clone(),
                    approver: None,
                    approval_at: None,
                    implemented_at: None,
                    emergency_label_matched,
                    retrospective_deadline: None,
                    transitions,
                    linked_pull_requests,
                    standing: TicketStanding::UnreadableHistory,
                    reason: format!(
                        "Ticket is in {} but lacks both a status transition and a readable created timestamp.",
                        spec.domain.status_noun(),
                    ),
                });
                continue;
            }
            TicketAnalysis::FutureTimestamp(future_ts) => {
                let linked_pull_requests = if spec.require_remote_links {
                    let (links, next, disabled) =
                        apply_remote_links(&ticket.remote_links, coverage, false);
                    issue_linking_disabled |= disabled;
                    coverage = next;
                    links
                } else {
                    Vec::new()
                };
                coverage = coverage.and(true, CoverageReason::Contradictory);
                checked_inc(&mut counts.sampled_tickets)?;
                checked_inc(&mut counts.undecided)?;
                counts.record_approval_rule(approval_rule)?;
                ticket_results.push(TicketResult {
                    key: ticket.key.clone(),
                    issue_id: ticket.issue_id.clone(),
                    project_key: ticket.project_key.clone(),
                    issue_type: ticket.issue_type.clone(),
                    labels: ticket.labels.clone(),
                    title: ticket.title.clone(),
                    current_status: ticket.current_status.clone(),
                    approval_rule,
                    requester: ticket.requester.clone(),
                    approver: None,
                    approval_at: None,
                    implemented_at: Some(future_ts),
                    emergency_label_matched,
                    retrospective_deadline: None,
                    transitions,
                    linked_pull_requests,
                    standing: TicketStanding::UnreadableHistory,
                    reason: match spec.domain {
                        ApprovalDomain::Change => "Ticket implementation timestamp is after the run observation time (clock anomaly).".to_owned(),
                        ApprovalDomain::AccessRequest => "Ticket access-granted timestamp is after the run observation time (clock anomaly).".to_owned(),
                    },
                });
                continue;
            }
            TicketAnalysis::Evaluated(evaluated) => evaluated,
        };

        let linked_pull_requests = if spec.require_remote_links {
            let (links, next, disabled) = apply_remote_links(&ticket.remote_links, coverage, true);
            issue_linking_disabled |= disabled;
            coverage = next;
            links
        } else {
            Vec::new()
        };
        if let Some(gap) = coverage_gap {
            coverage = coverage.and(true, gap);
        }
        if let Some(missing_key) = missing_parameter {
            coverage = coverage.and(true, CoverageReason::SettingNotSet);
            push_unique(&mut runtime_missing_parameters, missing_key);
        }

        checked_inc(&mut counts.sampled_tickets)?;
        counts.record_approval_rule(approval_rule)?;

        match standing {
            TicketStanding::Approved => checked_inc(&mut counts.approved)?,
            TicketStanding::RetrospectivelyApproved => {
                checked_inc(&mut counts.retrospectively_approved)?;
                tickets_retrospectively_approved.push(ticket.key.clone());
            }
            TicketStanding::SelfApproved => {
                checked_inc(&mut counts.self_approved)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::Unapproved => {
                checked_inc(&mut counts.unapproved)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::ApprovedAfterImplementation => {
                checked_inc(&mut counts.approved_after_implementation)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::ApprovedAfterGrant => {
                checked_inc(&mut counts.approved_after_grant)?;
                tickets_without_approval.push(ticket.key.clone());
            }
            TicketStanding::EmergencyApprovalPending => {
                checked_inc(&mut counts.emergency_pending)?;
            }
            TicketStanding::ApprovalRecordUnavailable
            | TicketStanding::UnreadableHistory
            | TicketStanding::UnreadableApproval
            | TicketStanding::MissingRequester
            | TicketStanding::ApproverIdentityMissing
            | TicketStanding::SettingNotSet => {
                checked_inc(&mut counts.undecided)?;
            }
        }

        ticket_results.push(TicketResult {
            key: ticket.key.clone(),
            issue_id: ticket.issue_id.clone(),
            project_key: ticket.project_key.clone(),
            issue_type: ticket.issue_type.clone(),
            labels: ticket.labels.clone(),
            title: ticket.title.clone(),
            current_status: ticket.current_status.clone(),
            approval_rule,
            requester: ticket.requester.clone(),
            approver,
            approval_at,
            implemented_at: Some(implemented_at),
            emergency_label_matched,
            retrospective_deadline,
            transitions,
            linked_pull_requests,
            standing,
            reason,
        });
    }

    tickets_without_approval.sort();
    tickets_without_approval.dedup();
    tickets_retrospectively_approved.sort();
    tickets_retrospectively_approved.dedup();

    Ok(Ok(DomainEvaluation {
        coverage,
        missing_parameters: runtime_missing_parameters,
        issue_linking_disabled,
        tickets: ticket_results,
        tickets_without_approval,
        tickets_retrospectively_approved,
        counts,
    }))
}

pub(crate) fn evaluate_checked(
    inputs: &Inputs,
    parameters: &Parameters,
    overlap_mode: OverlapCoverageMode,
) -> Result<(Assessment, JudgedInputs), ReplayError> {
    let normalized = parameters.normalized();
    let spec = DomainSpec {
        domain: ApprovalDomain::Change,
        project_keys: normalized.project_keys.as_deref(),
        issue_types: normalized.issue_types.as_deref(),
        approved_statuses: normalized.approved_statuses.as_deref(),
        target_statuses: normalized.implemented_statuses.as_deref(),
        lookback_days: normalized.lookback_days,
        emergency_label: normalized.emergency_label.as_deref(),
        retrospective_approval_days: normalized.retrospective_approval_days,
        has_approved_statuses: normalized.has_approved_statuses(),
        missing_parameters: normalized
            .blocking_keys()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        has_overlap: !normalized.overlapping_statuses().is_empty(),
        approved_statuses_key: APPROVED_STATUSES.key,
        require_remote_links: true,
        overlap_mode,
    };
    let eval = match evaluate_domain(inputs, &spec)? {
        Ok(eval) => eval,
        Err(early_assessment) => return Ok((early_assessment, JudgedInputs::default())),
    };
    let judged = eval.counts.into_change_judged();
    let evaluated = judged
        .outcome(&normalized)
        .ok_or(ReplayError::CountOverflow)?;
    let settled = settle(&eval.coverage, evaluated);
    Ok((
        Assessment {
            outcome: Outcome::from_contract(settled),
            coverage: eval.coverage.state(),
            coverage_reasons: eval.coverage.reasons().to_vec(),
            missing_parameters: eval.missing_parameters,
            sampled_tickets: judged.sampled_tickets,
            approved: judged.approved,
            retrospectively_approved: judged.retrospectively_approved,
            self_approved: judged.self_approved,
            unapproved: judged.unapproved,
            approved_after_implementation: judged.approved_after_implementation,
            approved_after_grant: 0,
            emergency_pending: judged.emergency_pending,
            undecided: judged.undecided,
            issue_linking_disabled: eval.issue_linking_disabled,
            tickets: eval.tickets,
            tickets_without_approval: eval.tickets_without_approval,
            tickets_retrospectively_approved: eval.tickets_retrospectively_approved,
        },
        judged,
    ))
}

pub(crate) fn evaluate_access_checked(
    inputs: &Inputs,
    parameters: &AccessParameters,
) -> Result<(Assessment, AccessJudgedInputs), ReplayError> {
    let normalized = parameters.normalized();
    let spec = DomainSpec {
        domain: ApprovalDomain::AccessRequest,
        project_keys: normalized.project_keys.as_deref(),
        issue_types: normalized.issue_types.as_deref(),
        approved_statuses: normalized.approved_statuses.as_deref(),
        target_statuses: normalized.granted_statuses.as_deref(),
        lookback_days: normalized.lookback_days,
        emergency_label: None,
        retrospective_approval_days: None,
        has_approved_statuses: normalized.has_approved_statuses(),
        missing_parameters: normalized
            .blocking_keys()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        has_overlap: !normalized.overlapping_statuses().is_empty(),
        approved_statuses_key: ACCESS_APPROVED_STATUSES.key,
        require_remote_links: false,
        overlap_mode: OverlapCoverageMode::OverlappingSettings,
    };
    let eval = match evaluate_domain(inputs, &spec)? {
        Ok(eval) => eval,
        Err(early_assessment) => return Ok((early_assessment, AccessJudgedInputs::default())),
    };
    let judged = eval.counts.into_access_judged();
    let evaluated = judged
        .outcome(&normalized)
        .ok_or(ReplayError::CountOverflow)?;
    let settled = settle(&eval.coverage, evaluated);
    Ok((
        Assessment {
            outcome: Outcome::from_contract(settled),
            coverage: eval.coverage.state(),
            coverage_reasons: eval.coverage.reasons().to_vec(),
            missing_parameters: eval.missing_parameters,
            sampled_tickets: judged.sampled_tickets,
            approved: judged.approved,
            retrospectively_approved: 0,
            self_approved: judged.self_approved,
            unapproved: judged.unapproved,
            approved_after_implementation: 0,
            approved_after_grant: judged.approved_after_grant,
            emergency_pending: 0,
            undecided: judged.undecided,
            issue_linking_disabled: false,
            tickets: eval.tickets,
            tickets_without_approval: eval.tickets_without_approval,
            tickets_retrospectively_approved: Vec::new(),
        },
        judged,
    ))
}

/// Evaluates `inputs` under `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let parameters = Parameters::from_settings(settings);
    evaluate_checked(
        inputs,
        &parameters,
        OverlapCoverageMode::OverlappingSettings,
    )
    .map(|(assessment, _)| assessment)
    .unwrap_or_else(|_| Assessment::overflow_fallback())
}
