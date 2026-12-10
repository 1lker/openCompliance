//! Unified Jira Service Management (`service_desk`) approval gate and cycle evaluator for both
//! standard (pre-implementation / pre-grant) and emergency retrospective approval modes.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use chrono::{DateTime, Utc};

use super::types::{Actor, ApprovalDecision, ApprovalRecord, ReplayError};
use crate::ticketing_approval::{
    self, ApprovalDomain, CycleOutcome, EMERGENCY_LABEL_KEY, EmergencyPolicy,
    RETROSPECTIVE_APPROVAL_DAYS_KEY, RetrospectiveWindow, SharedStanding, WorkflowTransition,
    normalize_token, should_retain_extended_cycle, when,
};

/// Input bundle for [`evaluate_jsm_cycles`].
pub(crate) struct JsmCycleInput<'a> {
    pub records: &'a [ApprovalRecord],
    pub transitions: &'a [WorkflowTransition<'a, Actor>],
    pub target_statuses: &'a BTreeSet<String>,
    pub requester_id: &'a str,
    pub entries: &'a [DateTime<Utc>],
    pub first_candidate_idx: usize,
    pub standard_window_start: DateTime<Utc>,
    pub emergency: EmergencyPolicy<'a>,
    pub domain: ApprovalDomain,
}

#[derive(Clone, Copy)]
enum JsmEvalMode<'a> {
    Standard {
        domain: ApprovalDomain,
    },
    Emergency {
        matched_label: &'a str,
        window: RetrospectiveWindow,
        observed_at: DateTime<Utc>,
    },
}

impl JsmEvalMode<'_> {
    fn post_action_standing(self) -> SharedStanding {
        match self {
            Self::Standard { domain } => domain.post_action_standing(),
            Self::Emergency { .. } => SharedStanding::ApprovedAfterImplementation,
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum JsmGateKey {
    Named(String),
    Unnamed(usize),
}

enum JsmRecordEval<'a> {
    Pending,
    Declined {
        completed_at: Option<DateTime<Utc>>,
        missing_created_at: bool,
    },
    IndependentPreImpl {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    IndependentRetroTimely {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    IndependentPostImpl {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    SelfApproved {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    MissingIdentity,
    MissingCreatedAt,
}

enum JsmGateVerdict<'a> {
    SelfApproved {
        at: DateTime<Utc>,
        actor: &'a Actor,
        reason: String,
    },
    Unapproved {
        reason: String,
    },
    ApprovedAfterAction {
        at: DateTime<Utc>,
        actor: &'a Actor,
        reason: String,
    },
    ApproverIdentityMissing {
        reason: String,
    },
    EmergencyApprovalPending {
        at: Option<DateTime<Utc>>,
        actor: Option<&'a Actor>,
        reason: String,
    },
    RetrospectivelyApproved {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
    Approved {
        at: DateTime<Utc>,
        actor: &'a Actor,
    },
}

struct JsmCycleBounds {
    cycle_impl: DateTime<Utc>,
    cycle_prior: Option<DateTime<Utc>>,
    cycle_reopen: Option<DateTime<Utc>>,
    next_impl: Option<DateTime<Utc>>,
    next_reopen: Option<DateTime<Utc>>,
}

fn approved_actors(record: &ApprovalRecord) -> Vec<&Actor> {
    record
        .approvers
        .iter()
        .filter(|entry| entry.decision == Some(ApprovalDecision::Approved))
        .filter_map(|entry| entry.actor.as_ref())
        .filter(|actor| !actor.account_id.trim().is_empty())
        .collect()
}

fn classify_jsm_record<'a>(
    record: &'a ApprovalRecord,
    requester_id: &str,
    implemented_at: DateTime<Utc>,
    require_created_at: bool,
    mode: JsmEvalMode<'_>,
) -> JsmRecordEval<'a> {
    match record.final_decision {
        ApprovalDecision::Pending => JsmRecordEval::Pending,
        ApprovalDecision::Declined => JsmRecordEval::Declined {
            completed_at: record.completed_at,
            missing_created_at: require_created_at && record.created_at.is_none(),
        },
        ApprovalDecision::Approved => {
            let Some(completed_at) = record.completed_at else {
                return JsmRecordEval::MissingIdentity;
            };
            let actors = approved_actors(record);
            if actors.is_empty() {
                return JsmRecordEval::MissingIdentity;
            }
            let mut independent: Vec<&Actor> = actors
                .iter()
                .copied()
                .filter(|actor| actor.account_id.trim() != requester_id)
                .collect();
            independent.sort_by(|a, b| a.account_id.cmp(&b.account_id));
            let mut self_actors: Vec<&Actor> = actors
                .iter()
                .copied()
                .filter(|actor| actor.account_id.trim() == requester_id)
                .collect();
            self_actors.sort_by(|a, b| a.account_id.cmp(&b.account_id));

            let Some(&actor) = independent.first() else {
                return JsmRecordEval::SelfApproved {
                    at: completed_at,
                    actor: self_actors[0],
                };
            };

            match mode {
                JsmEvalMode::Standard { .. } => {
                    if completed_at <= implemented_at {
                        if require_created_at && record.created_at.is_none() {
                            JsmRecordEval::MissingCreatedAt
                        } else {
                            JsmRecordEval::IndependentPreImpl {
                                at: completed_at,
                                actor,
                            }
                        }
                    } else {
                        JsmRecordEval::IndependentPostImpl {
                            at: completed_at,
                            actor,
                        }
                    }
                }
                JsmEvalMode::Emergency { window, .. } => {
                    if require_created_at && record.created_at.is_none() {
                        JsmRecordEval::MissingCreatedAt
                    } else if completed_at <= implemented_at {
                        JsmRecordEval::IndependentPreImpl {
                            at: completed_at,
                            actor,
                        }
                    } else if completed_at <= window.approval_upper {
                        JsmRecordEval::IndependentRetroTimely {
                            at: completed_at,
                            actor,
                        }
                    } else {
                        JsmRecordEval::IndependentPostImpl {
                            at: completed_at,
                            actor,
                        }
                    }
                }
            }
        }
    }
}

fn evaluate_jsm_gate<'a>(
    records: &[&'a ApprovalRecord],
    requester_id: &str,
    implemented_at: DateTime<Utc>,
    require_created_at: bool,
    mode: JsmEvalMode<'_>,
) -> JsmGateVerdict<'a> {
    let evals: Vec<JsmRecordEval<'a>> = records
        .iter()
        .map(|rec| classify_jsm_record(rec, requester_id, implemented_at, require_created_at, mode))
        .collect();

    let latest_valid_pre: Option<(DateTime<Utc>, &'a Actor)> = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmRecordEval::IndependentPreImpl { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())));

    let latest_post: Option<(DateTime<Utc>, &'a Actor)> = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmRecordEval::IndependentPostImpl { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())));

    let earliest_self: Option<(DateTime<Utc>, &'a Actor)> = evals
        .iter()
        .filter_map(|eval| match *eval {
            JsmRecordEval::SelfApproved { at, actor } => Some((at, actor)),
            _ => None,
        })
        .min_by_key(|(at, actor)| (*at, actor.account_id.as_str()));

    match mode {
        JsmEvalMode::Standard { domain } => {
            if let Some((at, actor)) = earliest_self {
                let reason = if at <= implemented_at {
                    format!(
                        "Self-approved by the ticket requester via a Jira Service Management approval record before {}; an independent approver is required.",
                        domain.action_noun(),
                    )
                } else {
                    format!(
                        "Self-approved by the ticket requester via a Jira Service Management approval record after {}; independent {} approval is required.",
                        domain.action_noun(),
                        domain.pre_action_adj(),
                    )
                };
                return JsmGateVerdict::SelfApproved { at, actor, reason };
            }

            if evals
                .iter()
                .any(|eval| matches!(eval, JsmRecordEval::Pending))
            {
                return JsmGateVerdict::Unapproved {
                    reason: format!(
                        "A Jira Service Management approval gate is still pending after {}.",
                        domain.action_noun(),
                    ),
                };
            }

            let has_unsuperseded_declined = evals.iter().any(|eval| match *eval {
                JsmRecordEval::Declined { completed_at, .. } => {
                    !matches!((completed_at, latest_valid_pre), (Some(d_at), Some((v_at, _))) if v_at > d_at)
                }
                _ => false,
            });
            if has_unsuperseded_declined {
                return JsmGateVerdict::Unapproved {
                    reason: "A Jira Service Management approval gate was declined and not superseded by a later independent approval."
                        .to_owned(),
                };
            }

            if let Some((at, actor)) = latest_post {
                return JsmGateVerdict::ApprovedAfterAction {
                    at,
                    actor,
                    reason: format!(
                        "Approved via Jira Service Management approval record only after the ticket reached {}.",
                        domain.status_noun(),
                    ),
                };
            }

            if evals
                .iter()
                .any(|eval| matches!(eval, JsmRecordEval::MissingIdentity))
            {
                return JsmGateVerdict::ApproverIdentityMissing {
                    reason: "A Jira Service Management approval record has finalDecision=approved but lacks a completion timestamp or approving accountId."
                        .to_owned(),
                };
            }

            if evals.iter().any(|eval| {
                matches!(
                    eval,
                    JsmRecordEval::MissingCreatedAt
                        | JsmRecordEval::Declined {
                            missing_created_at: true,
                            ..
                        }
                )
            }) {
                return JsmGateVerdict::ApproverIdentityMissing {
                    reason: match domain {
                        ApprovalDomain::Change => "A Jira Service Management approval record on a reopened cycle lacks a createdDate timestamp, so creation after the prior implementation cannot be verified.".to_owned(),
                        ApprovalDomain::AccessRequest => "A Jira Service Management approval record on a reopened cycle lacks a createdDate timestamp, so creation after the prior grant cannot be verified.".to_owned(),
                    },
                };
            }

            let (at, actor) =
                latest_valid_pre.expect("non-empty JSM gate without failures must be approved");
            JsmGateVerdict::Approved { at, actor }
        }
        JsmEvalMode::Emergency {
            matched_label,
            window,
            observed_at,
        } => {
            let deadline_text = when(Some(window.deadline));
            let within_window = window.is_open(observed_at);
            let late_reason = |at: DateTime<Utc>| {
                window.late_approval_reason(
                    "ticket",
                    matched_label,
                    "independent Jira Service Management approval",
                    at,
                )
            };

            let latest_valid_retro: Option<(DateTime<Utc>, &'a Actor)> = evals
                .iter()
                .filter_map(|eval| match *eval {
                    JsmRecordEval::IndependentRetroTimely { at, actor } => Some((at, actor)),
                    _ => None,
                })
                .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())));

            let latest_valid_any: Option<(DateTime<Utc>, &'a Actor)> = evals
                .iter()
                .filter_map(|eval| match *eval {
                    JsmRecordEval::IndependentPreImpl { at, actor }
                    | JsmRecordEval::IndependentRetroTimely { at, actor } => Some((at, actor)),
                    _ => None,
                })
                .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())));

            if evals
                .iter()
                .any(|eval| matches!(eval, JsmRecordEval::Pending))
            {
                return if within_window {
                    JsmGateVerdict::EmergencyApprovalPending {
                        at: None,
                        actor: None,
                        reason: format!(
                            "Emergency ticket (label '{matched_label}') has a pending Jira Service Management approval gate; awaits independent retrospective approval until {deadline_text}."
                        ),
                    }
                } else {
                    JsmGateVerdict::Unapproved {
                        reason: window.closed_window_reason(
                            "ticket",
                            matched_label,
                            observed_at,
                            "with a Jira Service Management approval gate still pending.",
                        ),
                    }
                };
            }

            let has_unsuperseded_declined = evals.iter().any(|eval| match *eval {
                JsmRecordEval::Declined { completed_at, .. } => {
                    !matches!((completed_at, latest_valid_any), (Some(d_at), Some((v_at, _))) if v_at > d_at)
                }
                _ => false,
            });
            if has_unsuperseded_declined {
                let late_supersedes_all_declines = latest_post.is_some()
                    && evals.iter().all(|eval| match *eval {
                        JsmRecordEval::Declined { completed_at, .. } => {
                            matches!((completed_at, latest_post), (Some(d_at), Some((l_at, _))) if l_at > d_at)
                        }
                        _ => true,
                    });
                if late_supersedes_all_declines && let Some((at, actor)) = latest_post {
                    return JsmGateVerdict::ApprovedAfterAction {
                        at,
                        actor,
                        reason: late_reason(at),
                    };
                }
                return if within_window {
                    JsmGateVerdict::EmergencyApprovalPending {
                        at: None,
                        actor: None,
                        reason: format!(
                            "Emergency ticket (label '{matched_label}') has a declined Jira Service Management approval gate not yet superseded by an independent approval; awaits retrospective approval until {deadline_text}."
                        ),
                    }
                } else {
                    JsmGateVerdict::Unapproved {
                        reason: window.closed_window_reason(
                            "ticket",
                            matched_label,
                            observed_at,
                            "with a declined Jira Service Management approval gate not superseded by a timely independent approval.",
                        ),
                    }
                };
            }

            if evals.iter().any(|eval| {
                matches!(
                    eval,
                    JsmRecordEval::MissingIdentity
                        | JsmRecordEval::MissingCreatedAt
                        | JsmRecordEval::Declined {
                            missing_created_at: true,
                            ..
                        }
                )
            }) {
                return if within_window {
                    JsmGateVerdict::ApproverIdentityMissing {
                        reason: format!(
                            "Emergency ticket (label '{matched_label}') has a Jira Service Management approval record missing completion, creation, or approver identity metadata; awaits verifiable independent retrospective approval until {deadline_text}."
                        ),
                    }
                } else {
                    JsmGateVerdict::Unapproved {
                        reason: window.closed_window_reason(
                            "ticket",
                            matched_label,
                            observed_at,
                            "without a verifiable independent Jira Service Management approval.",
                        ),
                    }
                };
            }

            if let Some((at, actor)) = latest_valid_retro {
                return JsmGateVerdict::RetrospectivelyApproved { at, actor };
            }

            if let Some((at, actor)) = latest_valid_pre
                && earliest_self.is_none()
            {
                return JsmGateVerdict::Approved { at, actor };
            }

            if let Some((at, actor)) = latest_post {
                return JsmGateVerdict::ApprovedAfterAction {
                    at,
                    actor,
                    reason: late_reason(at),
                };
            }

            if let Some((at, actor)) = earliest_self {
                return if within_window {
                    JsmGateVerdict::EmergencyApprovalPending {
                        at: Some(at),
                        actor: Some(actor),
                        reason: format!(
                            "Emergency ticket (label '{matched_label}') only has self-approval by the requester; awaits independent Jira Service Management retrospective approval until {deadline_text}."
                        ),
                    }
                } else {
                    JsmGateVerdict::SelfApproved {
                        at,
                        actor,
                        reason: window.closed_window_reason(
                            "ticket",
                            matched_label,
                            observed_at,
                            "with only self-approval by the requester.",
                        ),
                    }
                };
            }

            if within_window {
                JsmGateVerdict::EmergencyApprovalPending {
                    at: None,
                    actor: None,
                    reason: format!(
                        "Emergency ticket (label '{matched_label}') awaits independent Jira Service Management retrospective approval until {deadline_text}."
                    ),
                }
            } else {
                JsmGateVerdict::Unapproved {
                    reason: window.closed_window_reason(
                        "ticket",
                        matched_label,
                        observed_at,
                        "without an independent Jira Service Management approval.",
                    ),
                }
            }
        }
    }
}

fn evaluate_jsm_active_records(
    active_records: &[&ApprovalRecord],
    requester_id: &str,
    implemented_at: DateTime<Utc>,
    require_created_at: bool,
    mode: JsmEvalMode<'_>,
) -> (SharedStanding, Option<Actor>, Option<DateTime<Utc>>, String) {
    let mut gates: BTreeMap<JsmGateKey, Vec<&ApprovalRecord>> = BTreeMap::new();
    for (index, &record) in active_records.iter().enumerate() {
        let gate_key = match record
            .name
            .as_deref()
            .map(normalize_token)
            .filter(|name| !name.is_empty())
        {
            Some(name) => JsmGateKey::Named(name),
            None => JsmGateKey::Unnamed(index),
        };
        gates.entry(gate_key).or_default().push(record);
    }

    let verdicts: Vec<JsmGateVerdict<'_>> = gates
        .values()
        .map(|gate| {
            evaluate_jsm_gate(gate, requester_id, implemented_at, require_created_at, mode)
        })
        .collect();

    if let Some((at, actor, reason)) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmGateVerdict::SelfApproved { at, actor, reason } => Some((*at, *actor, reason)),
            _ => None,
        })
        .min_by_key(|&(at, actor, reason)| (at, actor.account_id.as_str(), reason.as_str()))
    {
        return (
            SharedStanding::SelfApproved,
            Some(actor.clone()),
            Some(at),
            reason.clone(),
        );
    }

    if let Some(reason) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmGateVerdict::Unapproved { reason } => Some(reason),
            _ => None,
        })
        .min()
    {
        return (SharedStanding::Unapproved, None, None, reason.clone());
    }

    if let Some((at, actor, reason)) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmGateVerdict::ApprovedAfterAction { at, actor, reason } => {
                Some((*at, *actor, reason))
            }
            _ => None,
        })
        .max_by_key(|(at, actor, _)| (*at, Reverse(actor.account_id.as_str())))
    {
        return (
            mode.post_action_standing(),
            Some(actor.clone()),
            Some(at),
            reason.clone(),
        );
    }

    if let Some(reason) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmGateVerdict::ApproverIdentityMissing { reason } => Some(reason),
            _ => None,
        })
        .min()
    {
        return (
            SharedStanding::ApproverIdentityMissing,
            None,
            None,
            reason.clone(),
        );
    }

    if let Some((at, actor, reason)) = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            JsmGateVerdict::EmergencyApprovalPending { at, actor, reason } => {
                Some((*at, *actor, reason))
            }
            _ => None,
        })
        .min_by_key(|(_, _, reason)| reason.as_str())
    {
        return (
            SharedStanding::EmergencyApprovalPending,
            actor.cloned(),
            at,
            reason.clone(),
        );
    }

    if let Some((at, actor)) = verdicts
        .iter()
        .filter_map(|verdict| match *verdict {
            JsmGateVerdict::RetrospectivelyApproved { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())))
    {
        let (matched_label, deadline) = match mode {
            JsmEvalMode::Emergency {
                matched_label,
                window,
                ..
            } => (matched_label, window.deadline),
            JsmEvalMode::Standard { .. } => {
                unreachable!("standard JSM mode never emits RetrospectivelyApproved")
            }
        };
        return (
            SharedStanding::RetrospectivelyApproved,
            Some(actor.clone()),
            Some(at),
            format!(
                "Emergency ticket (label '{matched_label}') retrospectively approved via Jira Service Management approval record by someone other than the requester before the retrospective deadline ({}).",
                when(Some(deadline)),
            ),
        );
    }

    let (at, actor) = verdicts
        .iter()
        .filter_map(|verdict| match *verdict {
            JsmGateVerdict::Approved { at, actor } => Some((at, actor)),
            _ => None,
        })
        .max_by_key(|(at, actor)| (*at, Reverse(actor.account_id.as_str())))
        .expect("non-empty JSM gates without failures must have an approval");

    let action_noun = match mode {
        JsmEvalMode::Standard { domain } => domain.action_noun(),
        JsmEvalMode::Emergency { .. } => ApprovalDomain::Change.action_noun(),
    };
    (
        SharedStanding::Approved,
        Some(actor.clone()),
        Some(at),
        format!(
            "Approved via Jira Service Management approval record by someone other than the requester before {action_noun}."
        ),
    )
}

fn evaluate_jsm_cycle(
    records: &[ApprovalRecord],
    requester_id: &str,
    bounds: JsmCycleBounds,
    emergency: EmergencyPolicy<'_>,
    domain: ApprovalDomain,
) -> Result<CycleOutcome<Actor>, ReplayError> {
    let JsmCycleBounds {
        cycle_impl,
        cycle_prior,
        cycle_reopen,
        next_impl,
        next_reopen,
    } = bounds;
    if cycle_prior.is_some() && cycle_reopen.is_none() {
        return Ok(CycleOutcome {
            standing: SharedStanding::UnreadableHistory,
            approver: None,
            approval_at: None,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: None,
            reason: format!(
                "Ticket re-entered {} without a recorded transition out of {}, so post-reopen approval cannot be verified.",
                domain.status_noun(),
                domain.statuses_noun(),
            ),
        });
    }

    let require_created_at = cycle_prior.is_some();
    let from_earlier_cycle = |record: &ApprovalRecord| -> bool {
        cycle_prior.is_some_and(|prior| record.created_at.is_some_and(|cr| cr <= prior))
            || cycle_reopen.is_some_and(|at| record.completed_at.is_some_and(|co| co <= at))
    };

    let unapproved_reason = || {
        if cycle_prior.is_some() && !records.is_empty() {
            format!(
                "No Jira Service Management approval was recorded {}.",
                domain.prior_cycle_phrase(),
            )
        } else {
            format!(
                "No Jira Service Management approval was recorded before {}.",
                domain.action_noun(),
            )
        }
    };

    let standard_mode = JsmEvalMode::Standard { domain };
    let (standing, approver, approval_at, reason) = match next_impl {
        Some(next_at) => {
            let completed_upper = next_reopen.unwrap_or(cycle_impl);
            let cycle_records: Vec<&ApprovalRecord> = records
                .iter()
                .filter(|record| {
                    !from_earlier_cycle(record)
                        && (record.created_at.is_some_and(|cr| cr <= cycle_impl)
                            || record.completed_at.is_some_and(|co| co <= completed_upper))
                })
                .collect();
            if !cycle_records.is_empty() {
                evaluate_jsm_active_records(
                    &cycle_records,
                    requester_id,
                    cycle_impl,
                    require_created_at,
                    standard_mode,
                )
            } else {
                let post_impl_approved: Vec<&ApprovalRecord> = records
                    .iter()
                    .filter(|record| {
                        !from_earlier_cycle(record)
                            && record.final_decision == ApprovalDecision::Approved
                            && record
                                .completed_at
                                .is_some_and(|c| c > cycle_impl && c <= next_at)
                            && !approved_actors(record).is_empty()
                    })
                    .collect();
                if !post_impl_approved.is_empty() {
                    evaluate_jsm_active_records(
                        &post_impl_approved,
                        requester_id,
                        cycle_impl,
                        require_created_at,
                        standard_mode,
                    )
                } else {
                    (
                        SharedStanding::Unapproved,
                        None,
                        None,
                        unapproved_reason(),
                    )
                }
            }
        }
        None => {
            let active_records: Vec<&ApprovalRecord> = records
                .iter()
                .filter(|record| !from_earlier_cycle(record))
                .collect();
            if active_records.is_empty() {
                (
                    SharedStanding::Unapproved,
                    None,
                    None,
                    unapproved_reason(),
                )
            } else {
                evaluate_jsm_active_records(
                    &active_records,
                    requester_id,
                    cycle_impl,
                    require_created_at,
                    standard_mode,
                )
            }
        }
    };

    if standing == SharedStanding::Approved {
        return Ok(CycleOutcome {
            standing,
            approver,
            approval_at,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: None,
            reason,
        });
    }

    match emergency {
        EmergencyPolicy::Inactive => Ok(CycleOutcome {
            standing,
            approver,
            approval_at,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: None,
            reason,
        }),
        EmergencyPolicy::MissingLabel => Ok(CycleOutcome {
            standing: SharedStanding::SettingNotSet,
            approver: None,
            approval_at: None,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: Some(EMERGENCY_LABEL_KEY),
            reason: "Ticket lacks independent pre-implementation approval and emergency_label is not set, so emergency retrospective approval eligibility cannot be determined."
                .to_owned(),
        }),
        EmergencyPolicy::MissingDays { matched_label } => Ok(CycleOutcome {
            standing: SharedStanding::SettingNotSet,
            approver: None,
            approval_at: None,
            implemented_at: cycle_impl,
            retrospective_deadline: None,
            missing_parameter: Some(RETROSPECTIVE_APPROVAL_DAYS_KEY),
            reason: format!(
                "Ticket carries emergency label '{matched_label}' and lacks independent pre-implementation approval, but retrospective_approval_days is not set."
            ),
        }),
        EmergencyPolicy::Active {
            matched_label,
            window: duration,
            observed_at,
        } => {
            let window = RetrospectiveWindow::from_duration(cycle_impl, duration, next_impl)?;
            let emergency_records: Vec<&ApprovalRecord> = match next_impl {
                Some(next_at) => records
                    .iter()
                    .filter(|record| {
                        !from_earlier_cycle(record)
                            && (record.created_at.is_some_and(|cr| cr <= cycle_impl)
                                || record.completed_at.is_some_and(|co| co <= next_at))
                    })
                    .collect(),
                None => records
                    .iter()
                    .filter(|record| !from_earlier_cycle(record))
                    .collect(),
            };
            let (e_standing, e_approver, e_approval_at, e_reason) = if emergency_records.is_empty()
            {
                let deadline_text = when(Some(window.deadline));
                if window.is_open(observed_at) {
                    (
                        SharedStanding::EmergencyApprovalPending,
                        None,
                        None,
                        format!(
                            "Emergency ticket (label '{matched_label}') awaits independent Jira Service Management retrospective approval until {deadline_text}."
                        ),
                    )
                } else {
                    (
                        SharedStanding::Unapproved,
                        None,
                        None,
                        window.closed_window_reason(
                            "ticket",
                            matched_label,
                            observed_at,
                            "without an independent Jira Service Management approval.",
                        ),
                    )
                }
            } else {
                evaluate_jsm_active_records(
                    &emergency_records,
                    requester_id,
                    cycle_impl,
                    require_created_at,
                    JsmEvalMode::Emergency {
                        matched_label,
                        window,
                        observed_at,
                    },
                )
            };
            Ok(CycleOutcome {
                standing: e_standing,
                approver: e_approver,
                approval_at: e_approval_at,
                implemented_at: cycle_impl,
                retrospective_deadline: Some(window.deadline),
                missing_parameter: None,
                reason: e_reason,
            })
        }
    }
}

/// Evaluates all candidate JSM implementation/grant cycles starting at `input.first_candidate_idx`,
/// drops extended-window cycles that resolved as passing strictly before
/// `input.standard_window_start`, and aggregates the retained cycles fail-closed.
///
/// Enforces [`EmergencyPolicy::Inactive`] for [`ApprovalDomain::AccessRequest`]. Returns
/// `Ok(None)` when no candidate cycle is retained.
pub(crate) fn evaluate_jsm_cycles(
    input: &JsmCycleInput<'_>,
) -> Result<Option<CycleOutcome<Actor>>, ReplayError> {
    let effective_emergency = if input.domain.allows_emergency() {
        input.emergency
    } else {
        EmergencyPolicy::Inactive
    };
    let entries = input.entries;
    let capacity = entries.len().saturating_sub(input.first_candidate_idx);
    let mut retained = Vec::with_capacity(capacity);
    for idx in input.first_candidate_idx..entries.len() {
        let cycle_impl = entries[idx];
        let cycle_prior = idx.checked_sub(1).map(|prev| entries[prev]);
        let cycle_reopen = cycle_prior.and_then(|prior| {
            ticketing_approval::first_reopen_exit_between(
                input.transitions,
                input.target_statuses,
                prior,
                cycle_impl,
            )
        });
        let next_impl = entries.get(idx + 1).copied();
        let next_reopen = next_impl.and_then(|next| {
            ticketing_approval::first_reopen_exit_between(
                input.transitions,
                input.target_statuses,
                cycle_impl,
                next,
            )
        });
        let outcome = evaluate_jsm_cycle(
            input.records,
            input.requester_id,
            JsmCycleBounds {
                cycle_impl,
                cycle_prior,
                cycle_reopen,
                next_impl,
                next_reopen,
            },
            effective_emergency,
            input.domain,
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
    Ok(ticketing_approval::aggregate_cycle_outcomes(retained))
}
