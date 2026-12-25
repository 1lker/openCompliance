//! Portable [`CheckResult`] builder and offline replay judges for Jira Cloud change-approval and
//! access-request-approval checks.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use super::{
    catalog::{
        ACCESS_APPROVED_STATUSES, ACCESS_PARAMETERS, ACCESS_RULE, APPROVED_STATUSES,
        COLLECTOR_VERSION, GRANTED_STATUSES, IMPLEMENTED_STATUSES, PARAMETERS, PARAMETERS_V1, RULE,
        SOURCE,
    },
    evaluate::{deduplicated_tickets, evaluate_access_checked, evaluate_checked},
    types::{
        AccessJudgedInputs, AccessParameters, ApprovalFetch, ApprovalRule, Assessment, Inputs,
        JudgedInputs, Parameters, RemoteLinksFetch, SourceError, TicketResult, TicketStanding,
    },
};
use crate::connector_contract::{CoverageState, FailingResource, portable};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Observation, Outcome as ContractOutcome, Target,
        portable::Judged,
    },
    limits,
    test_settings::{self, Settings},
    ticketing_approval::{
        ApprovalDomain, OverlapCoverageMode, fit_portable_observations, format_actor,
        rebuilt_coverage, truncate_chars, when, window_from_days,
    },
};

/// Target and run-timing metadata shared by portable [`CheckResult`] builders.
#[derive(Clone, Copy)]
pub(crate) struct CheckTarget<'a> {
    pub workspace: &'a str,
    pub target_id: &'a str,
    pub target_name: &'a str,
    pub started_at: DateTime<Utc>,
}

pub(super) fn judge_tickets(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    let parameters = Parameters::from_settings(&judged.settings);
    inputs.outcome(&parameters)
}

pub(super) fn judge_tickets_v1(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS_V1.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|counts| {
            counts.retrospectively_approved == 0
                && counts.emergency_pending == 0
                && counts.consistent()
        })?;
    let parameters = Parameters::from_settings(&judged.settings);
    inputs.outcome(&parameters)
}

pub(super) fn judge_access_tickets(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(ACCESS_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<AccessJudgedInputs>(judged.judged.clone())
        .ok()
        .filter(AccessJudgedInputs::consistent)?;
    let parameters = AccessParameters::from_settings(&judged.settings);
    inputs.outcome(&parameters)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RemoteLinksNote {
    None,
    IssueLinkingDisabled,
    ResponseTooLarge,
}

fn ticket_observation(
    domain: ApprovalDomain,
    ticket: &TicketResult,
    observed_at: DateTime<Utc>,
    remote_links_note: RemoteLinksNote,
) -> Observation {
    let rule_text = match ticket.approval_rule {
        Some(ApprovalRule::JsmApprovalRecord) => "Rule: JSM approval record",
        Some(ApprovalRule::WorkflowStatusTransition) => "Rule: workflow status transition",
        None => "Rule: undetermined (missing projectTypeKey)",
    };
    let label_title = truncate_chars(&ticket.title, limits::TITLE_MAX);
    let label = if label_title.is_empty() {
        ticket.key.clone()
    } else {
        format!("{} — {label_title}", ticket.key)
    };
    let obs_key = if ticket.issue_id.trim().is_empty() {
        format!("ticket-{}", ticket.key)
    } else {
        format!("ticket-{}-{}", ticket.key, ticket.issue_id)
    };
    let detail = match domain {
        ApprovalDomain::Change => {
            let pr_text = if !ticket.linked_pull_requests.is_empty() {
                ticket
                    .linked_pull_requests
                    .iter()
                    .map(|pr| pr.url.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            } else if remote_links_note == RemoteLinksNote::IssueLinkingDisabled {
                "unavailable (Jira Issue Linking is disabled)".to_owned()
            } else if remote_links_note == RemoteLinksNote::ResponseTooLarge {
                format!(
                    "unavailable ({})",
                    open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
                )
            } else {
                "none".to_owned()
            };
            let emergency_text = match (
                ticket.emergency_label_matched.as_deref(),
                ticket.retrospective_deadline,
            ) {
                (Some(matched), Some(deadline)) => format!(
                    "; emergency label '{matched}', retrospective deadline {}",
                    when(Some(deadline))
                ),
                (Some(matched), None) if ticket.standing == TicketStanding::SettingNotSet => {
                    format!("; emergency label '{matched}' (retrospective window unset)")
                }
                _ => String::new(),
            };
            format!(
                "{rule_text}; requester {}; approver {}; approved {}; implemented {}{emergency_text}; {} status transitions; linked PRs: {pr_text}. {}",
                format_actor(ticket.requester.as_ref()),
                format_actor(ticket.approver.as_ref()),
                when(ticket.approval_at),
                when(ticket.implemented_at),
                ticket.transitions.len(),
                ticket.reason,
            )
        }
        ApprovalDomain::AccessRequest => format!(
            "{rule_text}; requester {}; approver {}; approved {}; granted {}; {} status transitions. {}",
            format_actor(ticket.requester.as_ref()),
            format_actor(ticket.approver.as_ref()),
            when(ticket.approval_at),
            when(ticket.implemented_at),
            ticket.transitions.len(),
            ticket.reason,
        ),
    };
    Observation {
        key: obs_key,
        label,
        detail,
        source: format!("{SOURCE}, issue {}", ticket.key),
        observed_at,
    }
}

fn listing_error_detail(domain: ApprovalDomain, error: SourceError) -> &'static str {
    match (domain, error) {
        (ApprovalDomain::Change, SourceError::Authentication) => {
            "Jira Cloud refused the configured API token (HTTP 401), so change tickets could not be read."
        }
        (ApprovalDomain::AccessRequest, SourceError::Authentication) => {
            "Jira Cloud refused the configured API token (HTTP 401), so access request tickets could not be read."
        }
        (_, SourceError::ScopeDenied) => {
            "Jira Cloud returned HTTP 403 on GET /rest/api/3/search/jql: grant the read:jira-work scope."
        }
        (ApprovalDomain::Change, SourceError::RateLimited) => {
            "Jira Cloud returned HTTP 429 beyond the retry budget, so tickets could not be read in full."
        }
        (ApprovalDomain::AccessRequest, SourceError::RateLimited) => {
            "Jira Cloud returned HTTP 429 beyond the retry budget, so access request tickets could not be read in full."
        }
        (ApprovalDomain::Change, SourceError::PaginationGap) => {
            "The Jira Cloud ticket listing stopped before its final page or returned an inconsistent pagination token, so coverage is incomplete."
        }
        (ApprovalDomain::AccessRequest, SourceError::PaginationGap) => {
            "The Jira Cloud access-request ticket listing stopped before its final page or returned an inconsistent pagination token, so coverage is incomplete."
        }
        (ApprovalDomain::Change, SourceError::Unavailable) => {
            "Jira Cloud could not be reached, so change tickets could not be read."
        }
        (ApprovalDomain::AccessRequest, SourceError::Unavailable) => {
            "Jira Cloud could not be reached, so access request tickets could not be read."
        }
        (_, SourceError::InvalidResponse) => {
            "Jira Cloud returned an unreadable issue search response."
        }
        (_, SourceError::ResponseTooLarge) => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        }
    }
}

struct ResultBuildSpec<'a> {
    domain: ApprovalDomain,
    target: CheckTarget<'a>,
    inputs: &'a Inputs,
    assessment: &'a Assessment,
    settings: &'a Settings,
    lookback_days: Option<u32>,
    overlapping: Vec<String>,
    judged: serde_json::Value,
    jsm_approval_tickets: u32,
    workflow_transition_tickets: u32,
}

fn build_summary_detail(spec: &ResultBuildSpec<'_>) -> String {
    let assessment = spec.assessment;
    let overlapping = &spec.overlapping;
    match spec.domain {
        ApprovalDomain::Change => {
            if !assessment.missing_parameters.is_empty()
                && !overlapping.is_empty()
                && assessment.sampled_tickets == 0
            {
                format!(
                    "Required Jira approval test settings are unset or invalid, and approved statuses overlap implemented statuses ({}), so tickets could not be judged.",
                    overlapping.join(", ")
                )
            } else if !assessment.missing_parameters.is_empty() && assessment.sampled_tickets == 0 {
                "Required Jira approval test settings are unset or invalid, so tickets could not be judged."
                    .to_owned()
            } else if !overlapping.is_empty() {
                format!(
                    "Approved statuses and implemented statuses overlap ({}), so pre-implementation approval cannot be established.",
                    overlapping.join(", ")
                )
            } else if let Some(error) = spec.inputs.listing_error
                && assessment.sampled_tickets == 0
            {
                listing_error_detail(ApprovalDomain::Change, error).to_owned()
            } else if assessment.sampled_tickets == 0 {
                "No implemented change tickets were sampled in the configured projects and audit period; empty listings stay insufficient evidence because Browse projects or issue security levels can hide issues."
                    .to_owned()
            } else if assessment.retrospectively_approved > 0 || assessment.emergency_pending > 0 {
                format!(
                    "{} of {} sampled Jira tickets passed ({} pre-implementation, {} retrospective emergency approval; {} JSM approval record, {} workflow status transition); {} self-approved, {} unapproved, {} approved after implementation, {} awaiting retrospective approval, {} undecided.",
                    assessment
                        .approved
                        .saturating_add(assessment.retrospectively_approved),
                    assessment.sampled_tickets,
                    assessment.approved,
                    assessment.retrospectively_approved,
                    spec.jsm_approval_tickets,
                    spec.workflow_transition_tickets,
                    assessment.self_approved,
                    assessment.unapproved,
                    assessment.approved_after_implementation,
                    assessment.emergency_pending,
                    assessment.undecided,
                )
            } else {
                format!(
                    "{} of {} sampled Jira tickets have independent pre-implementation approval ({} JSM approval record, {} workflow status transition); {} self-approved, {} unapproved, {} approved after implementation, {} undecided.",
                    assessment.approved,
                    assessment.sampled_tickets,
                    spec.jsm_approval_tickets,
                    spec.workflow_transition_tickets,
                    assessment.self_approved,
                    assessment.unapproved,
                    assessment.approved_after_implementation,
                    assessment.undecided,
                )
            }
        }
        ApprovalDomain::AccessRequest => {
            if !assessment.missing_parameters.is_empty()
                && !overlapping.is_empty()
                && assessment.sampled_tickets == 0
            {
                format!(
                    "Required Jira access-request test settings are unset or invalid, and approved statuses overlap access-granted statuses ({}), so access requests could not be judged.",
                    overlapping.join(", ")
                )
            } else if !assessment.missing_parameters.is_empty() && assessment.sampled_tickets == 0 {
                "Required Jira access-request test settings are unset or invalid, so access requests could not be judged."
                    .to_owned()
            } else if !overlapping.is_empty() {
                format!(
                    "Approved statuses and access-granted statuses overlap ({}), so approval before access is granted cannot be established.",
                    overlapping.join(", ")
                )
            } else if let Some(error) = spec.inputs.listing_error
                && assessment.sampled_tickets == 0
            {
                listing_error_detail(ApprovalDomain::AccessRequest, error).to_owned()
            } else if assessment.sampled_tickets == 0 {
                "No granted access request tickets were sampled in the configured projects and audit period; empty listings stay insufficient evidence because Browse projects or issue security levels can hide issues."
                    .to_owned()
            } else {
                format!(
                    "{} of {} sampled Jira access requests have independent approval before access was granted ({} JSM approval record, {} workflow status transition); {} self-approved, {} unapproved, {} approved after grant, {} undecided.",
                    assessment.approved,
                    assessment.sampled_tickets,
                    spec.jsm_approval_tickets,
                    spec.workflow_transition_tickets,
                    assessment.self_approved,
                    assessment.unapproved,
                    assessment.approved_after_grant,
                    assessment.undecided,
                )
            }
        }
    }
}

fn failing_issues(assessment: &Assessment) -> Option<Vec<FailingResource>> {
    if assessment.coverage != CoverageState::Complete
        || assessment.tickets.iter().any(|t| t.standing.is_undecided())
    {
        return None;
    }
    assessment
        .tickets
        .iter()
        .filter(|ticket| ticket.standing.is_failure())
        .map(|ticket| {
            let id = &ticket.issue_id;
            // The client substitutes the issue key when Jira omits the numeric ID.
            if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            Some(FailingResource::new(format!("issue/{id}"), &ticket.key))
        })
        .collect()
}

fn build_check_result(spec: ResultBuildSpec<'_>) -> CheckResult {
    let finished_at = spec.inputs.observed_at;
    let window_from = window_from_days(finished_at, spec.lookback_days);
    let assessment = spec.assessment;
    let domain = spec.domain;

    let summary_label = match domain {
        ApprovalDomain::Change => "Sampled change tickets",
        ApprovalDomain::AccessRequest => "Sampled access request tickets",
    };
    let mut facts = vec![Observation {
        key: "tickets".to_owned(),
        label: summary_label.to_owned(),
        detail: build_summary_detail(&spec),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    let seen_scopes: BTreeSet<&str> = spec
        .inputs
        .missing_scopes
        .iter()
        .map(String::as_str)
        .collect();
    for scope in seen_scopes {
        facts.push(Observation {
            key: format!("scope-{scope}"),
            label: "Scope not granted".to_owned(),
            detail: format!("Jira Cloud refused a read request that requires {scope}."),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !spec.inputs.unseen_projects.is_empty() {
        facts.push(Observation {
            key: "projects-not-visible".to_owned(),
            label: "Projects not visible".to_owned(),
            detail: format!(
                "Jira does not list these configured projects for the connected account, so their tickets were not read: {}. Check the project keys and grant the account Browse projects.",
                spec.inputs.unseen_projects.join(", ")
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if spec.inputs.names_unread.is_some() {
        facts.push(Observation {
            key: "names-not-checked".to_owned(),
            label: "Names not checked".to_owned(),
            detail: "Jira did not say whether every name in this test's settings exists, so the test cannot pass on this run.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !spec.inputs.unknown_names.is_empty() {
        facts.push(Observation {
            key: "names-not-found".to_owned(),
            label: "Names not found".to_owned(),
            detail: format!(
                "The test cannot pass while its settings hold a name that Jira does not list: {}. Correct it on this test's Settings page, or remove it when it is an old name. Capital letters may matter.",
                spec.inputs.unknown_names.join(", ")
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if domain == ApprovalDomain::Change && assessment.issue_linking_disabled {
        facts.push(Observation {
            key: "issue-linking-disabled".to_owned(),
            label: "Issue linking disabled".to_owned(),
            detail: "Jira Cloud returned HTTP 403 on GET /rest/api/3/issue/{key}/remotelink because Issue Linking is disabled on this site, so linked pull requests could not be read."
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let (rule_identity, parameter_defs, overlap_keys) = match domain {
        ApprovalDomain::Change => (
            RULE,
            PARAMETERS.parameters,
            (APPROVED_STATUSES.key, IMPLEMENTED_STATUSES.key),
        ),
        ApprovalDomain::AccessRequest => (
            ACCESS_RULE,
            ACCESS_PARAMETERS.parameters,
            (ACCESS_APPROVED_STATUSES.key, GRANTED_STATUSES.key),
        ),
    };

    if !spec.overlapping.is_empty() {
        facts.push(Observation {
            key: "parameter-status-overlap".to_owned(),
            label: "Overlapping workflow statuses".to_owned(),
            detail: format!(
                "{} and {} must be disjoint; remove overlapping status(es) on this test's Settings page: {}.",
                overlap_keys.0,
                overlap_keys.1,
                spec.overlapping.join(", ")
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    for key in &assessment.missing_parameters {
        let detail = parameter_defs
            .iter()
            .find(|parameter| parameter.key == key)
            .map(test_settings::missing_setting_detail)
            .unwrap_or_else(|| format!("{key} is not set. Set it on this test's Settings page."));
        facts.push(Observation {
            key: format!("parameter-{key}"),
            label: "Parameter not set".to_owned(),
            detail,
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let blocking_settings: Vec<String> = assessment.missing_parameters.clone();
    let overlapping_settings: Vec<String> = if !spec.overlapping.is_empty() {
        vec![overlap_keys.0.to_owned(), overlap_keys.1.to_owned()]
    } else {
        Vec::new()
    };

    let mut disabled_tickets: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut oversized_remotelink_tickets: BTreeSet<(&str, &str)> = BTreeSet::new();
    if domain == ApprovalDomain::Change {
        for ticket in deduplicated_tickets(&spec.inputs.tickets) {
            let key = (ticket.key.as_str(), ticket.issue_id.as_str());
            match ticket.remote_links {
                RemoteLinksFetch::IssueLinkingDisabled => {
                    disabled_tickets.insert(key);
                }
                RemoteLinksFetch::Error {
                    error: SourceError::ResponseTooLarge,
                } => {
                    oversized_remotelink_tickets.insert(key);
                }
                _ => {}
            }
        }
    }

    if (spec.inputs.listing_error == Some(SourceError::ResponseTooLarge)
        && assessment.sampled_tickets > 0)
        || !oversized_remotelink_tickets.is_empty()
    {
        facts.push(Observation {
            key: "response-too-large".to_owned(),
            label: "Response exceeded size limit".to_owned(),
            detail: open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let requested_jsm = spec
        .inputs
        .tickets
        .iter()
        .any(|ticket| !matches!(ticket.approvals, ApprovalFetch::NotRequested));
    let mut requested_scope = vec!["issues".to_owned(), "changelog".to_owned()];
    if requested_jsm {
        requested_scope.push("jsm_approvals".to_owned());
    }
    if domain == ApprovalDomain::Change {
        requested_scope.push("remotelink".to_owned());
    }

    let mut listed: Vec<&TicketResult> = assessment.tickets.iter().collect();
    listed.sort_by_key(|ticket| {
        let priority = if ticket.standing.is_failure() {
            0u8
        } else if ticket.standing.is_undecided() {
            1u8
        } else if ticket.standing == TicketStanding::RetrospectivelyApproved {
            2u8
        } else {
            3u8
        };
        (priority, ticket.key.as_str(), ticket.issue_id.as_str())
    });

    let unjudged_early = (!assessment.missing_parameters.is_empty()
        || !spec.overlapping.is_empty()
        || spec.inputs.listing_error.is_some())
        && assessment.sampled_tickets == 0;
    let description = match (domain, unjudged_early) {
        (ApprovalDomain::Change, true) => {
            "Jira Cloud change approvals could not be judged because required settings were unset or overlapping, or the ticket listing was unreadable."
                .to_owned()
        }
        (ApprovalDomain::Change, false) => format!(
            "Jira Cloud and JSM change approvals across {} sampled implemented tickets ({} JSM approval record, {} workflow status transition).",
            assessment.sampled_tickets,
            spec.jsm_approval_tickets,
            spec.workflow_transition_tickets,
        ),
        (ApprovalDomain::AccessRequest, true) => {
            "Jira Cloud access request approvals could not be judged because required settings were unset or overlapping, or the ticket listing was unreadable."
                .to_owned()
        }
        (ApprovalDomain::AccessRequest, false) => format!(
            "Jira Cloud and JSM access request approvals across {} sampled granted tickets ({} JSM approval record, {} workflow status transition).",
            assessment.sampled_tickets,
            spec.jsm_approval_tickets,
            spec.workflow_transition_tickets,
        ),
    };

    let coverage = rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons);
    let result = fit_portable_observations(spec.target.workspace, listed.len(), |kept| {
        let mut observations = facts.clone();
        if domain == ApprovalDomain::Change
            && !assessment.tickets_retrospectively_approved.is_empty()
        {
            let shown_retro: Vec<&str> = listed[..kept]
                .iter()
                .filter(|ticket| ticket.standing == TicketStanding::RetrospectivelyApproved)
                .map(|ticket| ticket.key.as_str())
                .collect();
            let total_retro = assessment.tickets_retrospectively_approved.len();
            let detail = if shown_retro.len() == total_retro {
                format!(
                    "{total_retro} sampled ticket(s) passed only through retrospective emergency approval: {}.",
                    shown_retro.join(", "),
                )
            } else if shown_retro.is_empty() {
                format!(
                    "{total_retro} sampled ticket(s) passed only through retrospective emergency approval; the run's receipt holds each of them."
                )
            } else {
                format!(
                    "{total_retro} sampled ticket(s) passed only through retrospective emergency approval ({} listed below: {}; the run's receipt holds all of them).",
                    shown_retro.len(),
                    shown_retro.join(", "),
                )
            };
            observations.push(Observation {
                key: "retrospective-approvals".to_owned(),
                label: "Passed via retrospective emergency approval".to_owned(),
                detail,
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        observations.extend(listed[..kept].iter().map(|ticket| {
            let key = (ticket.key.as_str(), ticket.issue_id.as_str());
            let remote_links_note = if disabled_tickets.contains(&key) {
                RemoteLinksNote::IssueLinkingDisabled
            } else if oversized_remotelink_tickets.contains(&key) {
                RemoteLinksNote::ResponseTooLarge
            } else {
                RemoteLinksNote::None
            };
            ticket_observation(domain, ticket, finished_at, remote_links_note)
        }));
        if kept < listed.len() {
            observations.push(Observation {
                key: "tickets-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more tickets are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: rule_identity,
                target: Target {
                    id: spec.target.target_id.to_owned(),
                    name: spec.target.target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: requested_scope.clone(),
                    window_from,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at: spec.target.started_at,
                    finished_at,
                },
                coverage: coverage.clone(),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_judged(spec.judged.clone())
        .with_settings(spec.settings.clone())
        .with_blocking_settings(blocking_settings.iter().cloned())
        .with_overlapping_settings(overlapping_settings.iter().cloned())
    });
    portable::without_unfit_resources(
        spec.target.workspace,
        result.with_failing_resources(failing_issues(assessment)),
    )
}

/// Builds the portable [`CheckResult`] for `jira.change-and-access-approvals@2` using pre-computed
/// [`JudgedInputs`] so collection runs evaluate tickets once.
pub(crate) fn result_with_judged(
    target: CheckTarget<'_>,
    inputs: &Inputs,
    assessment: &Assessment,
    judged_inputs: &JudgedInputs,
    settings: &Settings,
) -> CheckResult {
    let parameters = Parameters::from_settings(settings);
    let overlapping = parameters.overlapping_statuses();
    let judged = serde_json::to_value(judged_inputs).unwrap_or_default();
    build_check_result(ResultBuildSpec {
        domain: ApprovalDomain::Change,
        target,
        inputs,
        assessment,
        settings,
        lookback_days: parameters.lookback_days,
        overlapping,
        judged,
        jsm_approval_tickets: judged_inputs.jsm_approval_tickets,
        workflow_transition_tickets: judged_inputs.workflow_transition_tickets,
    })
}

/// Builds the portable [`CheckResult`] for `jira.access-request-approvals@1` using pre-computed
/// [`AccessJudgedInputs`] so collection runs evaluate tickets once.
pub(crate) fn access_result_with_judged(
    target: CheckTarget<'_>,
    inputs: &Inputs,
    assessment: &Assessment,
    judged_inputs: &AccessJudgedInputs,
    settings: &Settings,
) -> CheckResult {
    let parameters = AccessParameters::from_settings(settings);
    let overlapping = parameters.overlapping_statuses();
    let judged = serde_json::to_value(judged_inputs).unwrap_or_default();
    build_check_result(ResultBuildSpec {
        domain: ApprovalDomain::AccessRequest,
        target,
        inputs,
        assessment,
        settings,
        lookback_days: parameters.lookback_days,
        overlapping,
        judged,
        jsm_approval_tickets: judged_inputs.jsm_approval_tickets,
        workflow_transition_tickets: judged_inputs.workflow_transition_tickets,
    })
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)`,
/// `.with_settings(...)`, `.with_blocking_settings(...)`, and `.with_overlapping_settings(...)`,
/// and binary-searching per-ticket observations (failing first, then undecided, then approved) so
/// `portable::fits` stays within `portable::MAX_BYTES` (64 KiB).
pub fn result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let parameters = Parameters::from_settings(settings);
    let (_, judged_inputs) = evaluate_checked(
        inputs,
        &parameters,
        OverlapCoverageMode::OverlappingSettings,
    )
    .unwrap_or_else(|_| (assessment.clone(), JudgedInputs::default()));
    result_with_judged(
        CheckTarget {
            workspace,
            target_id,
            target_name,
            started_at,
        },
        inputs,
        assessment,
        &judged_inputs,
        settings,
    )
}

/// Builds the portable [`CheckResult`] for `jira.access-request-approvals@1`, attaching
/// `.with_judged(...)`, `.with_settings(...)`, `.with_blocking_settings(...)`, and
/// `.with_overlapping_settings(...)`, and binary-searching per-ticket observations so
/// `portable::fits` stays within `portable::MAX_BYTES` (64 KiB).
pub fn access_result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let parameters = AccessParameters::from_settings(settings);
    let (_, judged_inputs) = evaluate_access_checked(inputs, &parameters)
        .unwrap_or_else(|_| (assessment.clone(), AccessJudgedInputs::default()));
    access_result_with_judged(
        CheckTarget {
            workspace,
            target_id,
            target_name,
            started_at,
        },
        inputs,
        assessment,
        &judged_inputs,
        settings,
    )
}
