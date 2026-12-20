//! Linear change and access-request approval rules as pure functions of what one run read.
//!
//! Linear has no native approval object, so approvals are verified from complete `IssueHistory`
//! workflow state transitions into operator-configured approved states by an actor other than the
//! issue's assignee at approval (a change; its creator if then unassigned) or creator (an access request) before
//! implementation or access grant. A stored receipt carries every normalized
//! issue input (metadata, state transitions, and sanitized linked pull request attachments — never
//! descriptions, comments, emails, or tokens) and the operator parameters used. Each recorded check
//! also carries its operator settings and compact judged counts (`JudgedInputs` /
//! `AccessJudgedInputs`), so both [`Receipt::replay`] and
//! `connector_contract::portable::verify_judged` reproduce the verdict offline.

mod catalog;
mod evaluate;
mod receipt;
mod result;
mod types;

#[cfg(test)]
pub(crate) use self::catalog::valid_team_key;
pub(crate) use self::evaluate::reaches_target;
pub(crate) use self::result::{CheckTarget, access_result_with_judged, result_with_judged};
pub(crate) use self::types::AssignmentChange;
pub use self::{
    catalog::{
        ACCESS_APPROVED_STATES, ACCESS_CATALOG, ACCESS_JUDGE, ACCESS_LOOKBACK_DAYS,
        ACCESS_PARAMETERS, ACCESS_RULE, ACCESS_RULE_ID, ACCESS_RULE_VERSION, ACCESS_TEAM_KEYS,
        ACCESS_TICKET_LABELS, APPROVED_STATES, CATALOG, COLLECTOR_VERSION, EMERGENCY_LABEL,
        GRANTED_STATES, IMPLEMENTED_STATES, JUDGE, JUDGE_V1, JUDGE_V2, LOOKBACK_DAYS,
        PARAMETER_INPUTS, PARAMETERS, PARAMETERS_V1, READ_SCOPE, RETROSPECTIVE_APPROVAL_DAYS, RULE,
        RULE_ID, RULE_V1, RULE_V2, RULE_VERSION, RULE_VERSION_V1, RULES, SCHEMA_VERSION, SCOPES,
        SOURCE, TEAM_KEYS, TICKET_LABELS,
    },
    evaluate::{assess, assess_access},
    receipt::{AccessRequestReceipt, Receipt},
    result::{access_result, result},
    types::{
        AccessJudgedInputs, AccessParameters, Actor, Assessment, AttachmentsFetch, HistoryFetch,
        Inputs, JudgedInputs, LinkedPullRequest, ObservedTicket, Outcome, Parameters, ReplayError,
        RuleSettings, SourceError, StateTransition, TicketResult, TicketStanding, run_health,
        run_health_all,
    },
};
