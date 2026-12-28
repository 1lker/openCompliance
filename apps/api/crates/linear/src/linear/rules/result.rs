//! Unified portable [`CheckResult`] builder and offline replay judges for Linear change-approval
//! and access-request-approval checks.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde_json::Value as JsonValue;

use super::{
    catalog::{
        ACCESS_APPROVED_STATES, ACCESS_PARAMETERS, ACCESS_RULE, APPROVED_STATES, COLLECTOR_VERSION,
        GRANTED_STATES, IMPLEMENTED_STATES, PARAMETERS, PARAMETERS_V1, RULE, SOURCE,
    },
    types::{
        AccessJudgedInputs, AccessParameters, Assessment, Inputs, JudgedInputs, Parameters,
        SourceError, TicketResult, TicketStanding,
    },
};
use crate::connector_contract::{CoverageState, FailingResource, portable};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Observation, Outcome as ContractOutcome,
        RuleIdentity, Target, portable::Judged,
    },
    limits,
    test_settings::{self, RuleParameters, Settings},
    ticketing_approval::{
        ApprovalDomain, fit_portable_observations, format_actor, rebuilt_coverage, truncate_chars,
        when, window_from_days,
    },
};

/// Workspace and connector target identity passed to portable [`CheckResult`] builders.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CheckTarget<'a> {
    pub workspace: &'a str,
    pub target_id: &'a str,
    pub target_name: &'a str,
}

pub(crate) fn judge_tickets(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    let parameters = Parameters::from_settings(&judged.settings);
    inputs.outcome(&parameters)
}

pub(crate) fn judge_tickets_v1(judged: &Judged<'_>) -> Option<ContractOutcome> {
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

pub(crate) fn judge_access_tickets(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(ACCESS_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<AccessJudgedInputs>(judged.judged.clone())
        .ok()
        .filter(AccessJudgedInputs::consistent)?;
    let parameters = AccessParameters::from_settings(&judged.settings);
    inputs.outcome(&parameters)
}

fn ticket_observation(
    domain: ApprovalDomain,
    ticket: &TicketResult,
    observed_at: DateTime<Utc>,
) -> Observation {
    let label_title = truncate_chars(&ticket.title, limits::TITLE_MAX);
    let label = if label_title.is_empty() {
        ticket.identifier.clone()
    } else {
        format!("{} — {label_title}", ticket.identifier)
    };
    let obs_key = if ticket.issue_id.trim().is_empty() {
        format!("ticket-{}", ticket.identifier)
    } else {
        format!("ticket-{}-{}", ticket.identifier, ticket.issue_id)
    };
    let detail = match domain {
        ApprovalDomain::Change => {
            let pr_text = if ticket.linked_pull_requests.is_empty() {
                "none".to_owned()
            } else {
                ticket
                    .linked_pull_requests
                    .iter()
                    .map(|pr| pr.url.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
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
            let assignee_text = ticket
                .assignee
                .as_ref()
                .map(|assignee| format!("; assignee {}", format_actor(Some(assignee))))
                .unwrap_or_default();
            format!(
                "Requester {}{assignee_text}; approver {}; approved {}; implemented {}{emergency_text}; {} state transitions; linked PRs: {pr_text}. {}",
                format_actor(ticket.requester.as_ref()),
                format_actor(ticket.approver.as_ref()),
                when(ticket.approval_at),
                when(ticket.implemented_at),
                ticket.transitions.len(),
                ticket.reason,
            )
        }
        ApprovalDomain::AccessRequest => format!(
            "Requester {}; approver {}; approved {}; granted {}; {} state transitions. {}",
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
        source: format!("{SOURCE}, issue {}", ticket.identifier),
        observed_at,
    }
}

fn listing_error_detail(domain: ApprovalDomain, inputs: &Inputs, error: SourceError) -> String {
    if inputs.organization_mismatch {
        return match domain {
            ApprovalDomain::Change => {
                "Linear returned an organization urlKey that does not match OPEN_COMPLIANCE_LINEAR_ORGANIZATION, so issues were not read."
            }
            ApprovalDomain::AccessRequest => {
                "Linear returned an organization urlKey that does not match OPEN_COMPLIANCE_LINEAR_ORGANIZATION, so access request issues were not read."
            }
        }
        .to_owned();
    }
    if !inputs.missing_teams.is_empty() {
        return match domain {
            ApprovalDomain::Change => format!(
                "Configured Linear team(s) could not be read (typo or private team without token access): {}.",
                inputs.missing_teams.join(", ")
            ),
            ApprovalDomain::AccessRequest => format!(
                "Configured Linear access-request team(s) could not be read (typo or private team without token access): {}.",
                inputs.missing_teams.join(", ")
            ),
        };
    }
    match error {
        SourceError::Authentication => match domain {
            ApprovalDomain::Change => {
                "Linear refused the configured OAuth token (HTTP 401 / AUTHENTICATION_ERROR), so change issues could not be read."
            }
            ApprovalDomain::AccessRequest => {
                "Linear refused the configured OAuth token (HTTP 401 / AUTHENTICATION_ERROR), so access request issues could not be read."
            }
        }
        .to_owned(),
        SourceError::ScopeDenied => {
            "Linear returned HTTP 403 / FORBIDDEN on GraphQL queries: grant the read OAuth scope."
                .to_owned()
        }
        SourceError::RateLimited => match domain {
            ApprovalDomain::Change => {
                "Linear returned HTTP 429 / RATELIMITED beyond the retry budget, so issues could not be read in full."
            }
            ApprovalDomain::AccessRequest => {
                "Linear returned HTTP 429 / RATELIMITED beyond the retry budget, so access request issues could not be read in full."
            }
        }
        .to_owned(),
        SourceError::PaginationGap => match domain {
            ApprovalDomain::Change => {
                "The Linear GraphQL listing stopped before its final page or returned an inconsistent pagination cursor, so coverage is incomplete."
            }
            ApprovalDomain::AccessRequest => {
                "The Linear GraphQL access-request listing stopped before its final page or returned an inconsistent pagination cursor, so coverage is incomplete."
            }
        }
        .to_owned(),
        SourceError::Unavailable => match domain {
            ApprovalDomain::Change => {
                "Linear could not be reached, so change issues could not be read."
            }
            ApprovalDomain::AccessRequest => {
                "Linear could not be reached, so access request issues could not be read."
            }
        }
        .to_owned(),
        SourceError::InvalidResponse => {
            "Linear returned an unreadable GraphQL response or GraphQL errors.".to_owned()
        }
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON.to_owned()
        }
    }
}

struct ResultContext<'a> {
    domain: ApprovalDomain,
    rule: RuleIdentity,
    rule_parameters: &'static RuleParameters,
    target: CheckTarget<'a>,
    inputs: &'a Inputs,
    assessment: &'a Assessment,
    judged: JsonValue,
    settings: &'a Settings,
    overlapping: Vec<String>,
    lookback_days: Option<u32>,
    started_at: DateTime<Utc>,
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
            if id.is_empty() || id.chars().any(char::is_whitespace) {
                return None;
            }
            Some(FailingResource::new(
                format!("issue/{id}"),
                &ticket.identifier,
            ))
        })
        .collect()
}

fn build_check_result(ctx: ResultContext<'_>) -> CheckResult {
    let finished_at = ctx.inputs.observed_at;
    let window_from = window_from_days(finished_at, ctx.lookback_days);
    let assessment = ctx.assessment;
    let overlapping = &ctx.overlapping;

    let summary_detail = if !assessment.missing_parameters.is_empty()
        && !overlapping.is_empty()
        && assessment.sampled_tickets == 0
    {
        match ctx.domain {
            ApprovalDomain::Change => format!(
                "Required Linear approval test settings are unset or invalid, and approved workflow states overlap implemented workflow states ({}), so issues could not be judged.",
                overlapping.join(", ")
            ),
            ApprovalDomain::AccessRequest => format!(
                "Required Linear access-request test settings are unset or invalid, and approved workflow states overlap access-granted workflow states ({}), so access requests could not be judged.",
                overlapping.join(", ")
            ),
        }
    } else if !assessment.missing_parameters.is_empty() && assessment.sampled_tickets == 0 {
        match ctx.domain {
            ApprovalDomain::Change => {
                "Required Linear approval test settings are unset or invalid, so issues could not be judged."
            }
            ApprovalDomain::AccessRequest => {
                "Required Linear access-request test settings are unset or invalid, so access requests could not be judged."
            }
        }
        .to_owned()
    } else if !overlapping.is_empty() {
        match ctx.domain {
            ApprovalDomain::Change => format!(
                "Approved workflow states and implemented workflow states overlap ({}), so pre-implementation approval cannot be established.",
                overlapping.join(", ")
            ),
            ApprovalDomain::AccessRequest => format!(
                "Approved workflow states and access-granted workflow states overlap ({}), so approval before access is granted cannot be established.",
                overlapping.join(", ")
            ),
        }
    } else if let Some(error) = ctx.inputs.listing_error
        && assessment.sampled_tickets == 0
    {
        listing_error_detail(ctx.domain, ctx.inputs, error)
    } else if assessment.sampled_tickets == 0 {
        match ctx.domain {
            ApprovalDomain::Change => {
                "No implemented change issues were sampled in the configured Linear teams and audit period; empty listings stay insufficient evidence because private teams or label filters can hide issues."
            }
            ApprovalDomain::AccessRequest => {
                "No granted access request issues were sampled in the configured Linear teams and audit period; empty listings stay insufficient evidence because private teams or label filters can hide issues."
            }
        }
        .to_owned()
    } else {
        match ctx.domain {
            ApprovalDomain::Change
                if assessment.retrospectively_approved > 0 || assessment.emergency_pending > 0 =>
            {
                format!(
                    "{} of {} sampled Linear issues passed ({} pre-implementation, {} retrospective emergency approval); {} self-approved, {} unapproved, {} approved after implementation, {} awaiting retrospective approval, {} undecided.",
                    assessment
                        .approved
                        .saturating_add(assessment.retrospectively_approved),
                    assessment.sampled_tickets,
                    assessment.approved,
                    assessment.retrospectively_approved,
                    assessment.self_approved,
                    assessment.unapproved,
                    assessment.approved_after_implementation,
                    assessment.emergency_pending,
                    assessment.undecided,
                )
            }
            ApprovalDomain::Change => format!(
                "{} of {} sampled Linear issues have an independent pre-implementation transition into an approved workflow state; {} self-approved, {} unapproved, {} approved after implementation, {} undecided.",
                assessment.approved,
                assessment.sampled_tickets,
                assessment.self_approved,
                assessment.unapproved,
                assessment.approved_after_implementation,
                assessment.undecided,
            ),
            ApprovalDomain::AccessRequest => format!(
                "{} of {} sampled Linear access requests have an independent pre-grant transition into an approved workflow state; {} self-approved, {} unapproved, {} approved after grant, {} undecided.",
                assessment.approved,
                assessment.sampled_tickets,
                assessment.self_approved,
                assessment.unapproved,
                assessment.approved_after_grant,
                assessment.undecided,
            ),
        }
    };

    let tickets_label = match ctx.domain {
        ApprovalDomain::Change => "Sampled change issues",
        ApprovalDomain::AccessRequest => "Sampled access request issues",
    };
    let mut facts = vec![Observation {
        key: "tickets".to_owned(),
        label: tickets_label.to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    let seen_scopes: BTreeSet<&str> = ctx
        .inputs
        .missing_scopes
        .iter()
        .map(String::as_str)
        .collect();
    for scope in seen_scopes {
        facts.push(Observation {
            key: format!("scope-{scope}"),
            label: "Scope not granted".to_owned(),
            detail: format!("Linear refused a read-only GraphQL query that requires {scope}."),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !ctx.inputs.missing_teams.is_empty() {
        let missing_teams_detail = match ctx.domain {
            ApprovalDomain::Change => format!(
                "Configured Linear team keys were absent from accessible teams (check for typos or grant the OAuth token or app access to private teams): {}.",
                ctx.inputs.missing_teams.join(", ")
            ),
            ApprovalDomain::AccessRequest => format!(
                "Configured Linear access-request team keys were absent from accessible teams (check for typos or grant the OAuth token or app access to private teams): {}.",
                ctx.inputs.missing_teams.join(", ")
            ),
        };
        facts.push(Observation {
            key: "teams-unreadable".to_owned(),
            label: "Teams not accessible".to_owned(),
            detail: missing_teams_detail,
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if ctx.inputs.names_unread.is_some() {
        facts.push(Observation {
            key: "names-not-checked".to_owned(),
            label: "Names not checked".to_owned(),
            detail: "Linear did not say whether every name in this test's settings exists, so the test cannot pass on this run.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !ctx.inputs.unknown_names.is_empty() {
        facts.push(Observation {
            key: "names-not-found".to_owned(),
            label: "Names not found".to_owned(),
            detail: format!(
                "The test cannot pass while its settings hold a name that Linear does not list: {}. Correct it on this test's Settings page, or remove it when it is an old name. Capital letters may matter.",
                ctx.inputs.unknown_names.join(", ")
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !overlapping.is_empty() {
        let overlap_detail = match ctx.domain {
            ApprovalDomain::Change => format!(
                "approved_states and implemented_states must be disjoint; remove overlapping state(s) on this test's Settings page: {}.",
                overlapping.join(", ")
            ),
            ApprovalDomain::AccessRequest => format!(
                "approved_states and granted_states must be disjoint; remove overlapping state(s) on this test's Settings page: {}.",
                overlapping.join(", ")
            ),
        };
        facts.push(Observation {
            key: "parameter-state-overlap".to_owned(),
            label: "Overlapping workflow states".to_owned(),
            detail: overlap_detail,
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    for key in &assessment.missing_parameters {
        let detail = ctx
            .rule_parameters
            .parameters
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
    let overlapping_settings: Vec<String> = if !overlapping.is_empty() {
        match ctx.domain {
            ApprovalDomain::Change => vec![
                APPROVED_STATES.key.to_owned(),
                IMPLEMENTED_STATES.key.to_owned(),
            ],
            ApprovalDomain::AccessRequest => vec![
                ACCESS_APPROVED_STATES.key.to_owned(),
                GRANTED_STATES.key.to_owned(),
            ],
        }
    } else {
        Vec::new()
    };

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
        (
            priority,
            ticket.identifier.as_str(),
            ticket.issue_id.as_str(),
        )
    });

    let description = if (!assessment.missing_parameters.is_empty()
        || !overlapping.is_empty()
        || ctx.inputs.listing_error.is_some())
        && assessment.sampled_tickets == 0
    {
        match ctx.domain {
            ApprovalDomain::Change => {
                "Linear change approvals could not be judged because required settings were unset or overlapping, or the issue listing was unreadable."
            }
            ApprovalDomain::AccessRequest => {
                "Linear access request approvals could not be judged because required settings were unset or overlapping, or the issue listing was unreadable."
            }
        }
        .to_owned()
    } else {
        match ctx.domain {
            ApprovalDomain::Change => format!(
                "Linear change approvals across {} sampled implemented issues.",
                assessment.sampled_tickets
            ),
            ApprovalDomain::AccessRequest => format!(
                "Linear access request approvals across {} sampled granted issues.",
                assessment.sampled_tickets
            ),
        }
    };

    let requested_scope = match ctx.domain {
        ApprovalDomain::Change => vec![
            "organization".to_owned(),
            "teams".to_owned(),
            "issues".to_owned(),
            "history".to_owned(),
            "attachments".to_owned(),
        ],
        ApprovalDomain::AccessRequest => vec![
            "organization".to_owned(),
            "teams".to_owned(),
            "issues".to_owned(),
            "history".to_owned(),
        ],
    };

    let coverage = rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons);
    let domain = ctx.domain;
    let rule = ctx.rule;
    let target = ctx.target;
    let settings = ctx.settings;
    let judged = &ctx.judged;
    let started_at = ctx.started_at;

    let result = fit_portable_observations(target.workspace, listed.len(), |kept| {
        let mut observations = facts.clone();
        if domain == ApprovalDomain::Change
            && !assessment.tickets_retrospectively_approved.is_empty()
        {
            let shown_retro: Vec<&str> = listed[..kept]
                .iter()
                .filter(|ticket| ticket.standing == TicketStanding::RetrospectivelyApproved)
                .map(|ticket| ticket.identifier.as_str())
                .collect();
            let total_retro = assessment.tickets_retrospectively_approved.len();
            let detail = if shown_retro.len() == total_retro {
                format!(
                    "{total_retro} sampled issue(s) passed only through retrospective emergency approval: {}.",
                    shown_retro.join(", "),
                )
            } else if shown_retro.is_empty() {
                format!(
                    "{total_retro} sampled issue(s) passed only through retrospective emergency approval; the run's receipt holds each of them."
                )
            } else {
                format!(
                    "{total_retro} sampled issue(s) passed only through retrospective emergency approval ({} listed below: {}; the run's receipt holds all of them).",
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
        observations.extend(
            listed[..kept]
                .iter()
                .map(|ticket| ticket_observation(domain, ticket, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "tickets-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more issues are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule,
                target: Target {
                    id: target.target_id.to_owned(),
                    name: target.target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: requested_scope.clone(),
                    window_from,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: coverage.clone(),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().cloned())
        .with_overlapping_settings(overlapping_settings.iter().cloned())
    });
    portable::without_unfit_resources(
        target.workspace,
        result.with_failing_resources(failing_issues(assessment)),
    )
}

fn judged_from_assessment(
    inputs: &Inputs,
    assessment: &Assessment,
    parameters: &Parameters,
) -> JudgedInputs {
    let normalized = parameters.normalized();
    let blocked = !normalized.blocking_keys().is_empty()
        || !normalized.overlapping_states().is_empty()
        || (inputs.listing_error.is_some() && inputs.tickets.is_empty());
    if blocked {
        return JudgedInputs::default();
    }
    let candidate = JudgedInputs {
        judged: true,
        sampled_tickets: assessment.sampled_tickets,
        approved: assessment.approved,
        retrospectively_approved: assessment.retrospectively_approved,
        self_approved: assessment.self_approved,
        unapproved: assessment.unapproved,
        approved_after_implementation: assessment.approved_after_implementation,
        emergency_pending: assessment.emergency_pending,
        undecided: assessment.undecided,
    };
    if candidate.consistent() {
        candidate
    } else {
        JudgedInputs::default()
    }
}

fn access_judged_from_assessment(
    inputs: &Inputs,
    assessment: &Assessment,
    parameters: &AccessParameters,
) -> AccessJudgedInputs {
    let normalized = parameters.normalized();
    let blocked = !normalized.blocking_keys().is_empty()
        || !normalized.overlapping_states().is_empty()
        || (inputs.listing_error.is_some() && inputs.tickets.is_empty());
    if blocked {
        return AccessJudgedInputs::default();
    }
    let candidate = AccessJudgedInputs {
        judged: true,
        sampled_tickets: assessment.sampled_tickets,
        approved: assessment.approved,
        self_approved: assessment.self_approved,
        unapproved: assessment.unapproved,
        approved_after_grant: assessment.approved_after_grant,
        undecided: assessment.undecided,
    };
    if candidate.consistent() {
        candidate
    } else {
        AccessJudgedInputs::default()
    }
}

/// Builds the portable [`CheckResult`] for `linear.change-and-access-approvals@3` using
/// pre-computed [`JudgedInputs`] so runs evaluate tickets once.
pub(crate) fn result_with_judged(
    target: CheckTarget<'_>,
    inputs: &Inputs,
    assessment: &Assessment,
    judged_inputs: &JudgedInputs,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let parameters = Parameters::from_settings(settings);
    let overlapping = parameters.overlapping_states();
    let judged = serde_json::to_value(judged_inputs).unwrap_or_default();
    build_check_result(ResultContext {
        domain: ApprovalDomain::Change,
        rule: RULE,
        rule_parameters: &PARAMETERS,
        target,
        inputs,
        assessment,
        judged,
        settings,
        overlapping,
        lookback_days: parameters.lookback_days,
        started_at,
    })
}

/// Builds the portable [`CheckResult`] for `linear.access-request-approvals@1` using
/// pre-computed [`AccessJudgedInputs`] so runs evaluate tickets once.
pub(crate) fn access_result_with_judged(
    target: CheckTarget<'_>,
    inputs: &Inputs,
    assessment: &Assessment,
    judged_inputs: &AccessJudgedInputs,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let parameters = AccessParameters::from_settings(settings);
    let overlapping = parameters.overlapping_states();
    let judged = serde_json::to_value(judged_inputs).unwrap_or_default();
    build_check_result(ResultContext {
        domain: ApprovalDomain::AccessRequest,
        rule: ACCESS_RULE,
        rule_parameters: &ACCESS_PARAMETERS,
        target,
        inputs,
        assessment,
        judged,
        settings,
        overlapping,
        lookback_days: parameters.lookback_days,
        started_at,
    })
}

/// Builds the portable [`CheckResult`] for one change-approval run, attaching `.with_judged(...)`,
/// `.with_settings(...)`, `.with_blocking_settings(...)`, and `.with_overlapping_settings(...)`,
/// and binary-searching per-issue observations (failing first, then undecided, then retrospective,
/// then approved) so `portable::fits` stays within `portable::MAX_BYTES` (64 KiB).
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
    let judged_inputs = judged_from_assessment(inputs, assessment, &parameters);
    result_with_judged(
        CheckTarget {
            workspace,
            target_id,
            target_name,
        },
        inputs,
        assessment,
        &judged_inputs,
        settings,
        started_at,
    )
}

/// Builds the portable [`CheckResult`] for `linear.access-request-approvals@1`, attaching
/// `.with_judged(...)`, `.with_settings(...)`, `.with_blocking_settings(...)`, and
/// `.with_overlapping_settings(...)`, and binary-searching per-issue observations so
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
    let judged_inputs = access_judged_from_assessment(inputs, assessment, &parameters);
    access_result_with_judged(
        CheckTarget {
            workspace,
            target_id,
            target_name,
        },
        inputs,
        assessment,
        &judged_inputs,
        settings,
        started_at,
    )
}
