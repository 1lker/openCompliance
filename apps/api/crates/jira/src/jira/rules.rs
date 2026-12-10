//! Jira Cloud and Jira Service Management change and access-request approval rules as pure
//! functions of what one run read.
//!
//! A stored receipt carries every normalized ticket input (metadata, status transitions, JSM
//! approval records, and sanitized linked pull request URLs — never descriptions, comments, or
//! credentials) and the operator parameters used. Each recorded check also carries its operator
//! settings and compact judged counts (`JudgedInputs` / `AccessJudgedInputs`), so both
//! [`Receipt::replay`] and `connector_contract::portable::verify_judged` reproduce the verdict
//! offline.

mod catalog;
mod evaluate;
mod jsm;
mod receipt;
mod result;
mod types;

#[cfg(test)]
pub(crate) use self::catalog::{valid_jira_name, valid_project_key};
pub use self::{
    catalog::{
        ACCESS_APPROVED_STATUSES, ACCESS_CATALOG, ACCESS_ISSUE_TYPES, ACCESS_JUDGE,
        ACCESS_LOOKBACK_DAYS, ACCESS_PARAMETERS, ACCESS_PROJECT_KEYS, ACCESS_RULE, ACCESS_RULE_ID,
        ACCESS_RULE_VERSION, APPROVED_STATUSES, CATALOG, COLLECTOR_VERSION, EMERGENCY_LABEL,
        GRANTED_STATUSES, IMPLEMENTED_STATUSES, ISSUE_TYPES, JUDGE, JUDGE_V1, LOOKBACK_DAYS,
        PARAMETER_INPUTS, PARAMETERS, PARAMETERS_V1, PROJECT_KEYS, RETROSPECTIVE_APPROVAL_DAYS,
        RULE, RULE_ID, RULE_V1, RULE_VERSION, RULE_VERSION_V1, RULES, SCHEMA_VERSION, SCOPES,
        SOURCE,
    },
    evaluate::{assess, assess_access},
    receipt::{AccessRequestReceipt, Receipt},
    result::{access_result, result},
    types::{
        AccessJudgedInputs, AccessParameters, Actor, ApprovalDecision, ApprovalFetch,
        ApprovalRecord, ApprovalRule, ApproverEntry, Assessment, ChangelogFetch, Inputs,
        JudgedInputs, LinkedPullRequest, ObservedTicket, Outcome, Parameters, RemoteLinksFetch,
        ReplayError, RuleSettings, SourceError, StatusTransition, TicketResult, TicketStanding,
        run_health, run_health_all,
    },
};
pub(crate) use self::{
    catalog::{SERVICEDESK_SCOPE, USER_SCOPE, WORK_SCOPE},
    evaluate::has_implementation_entry_since,
    result::{CheckTarget, access_result_with_judged, result_with_judged},
};
pub(crate) use crate::ticketing_approval::normalize_token;
