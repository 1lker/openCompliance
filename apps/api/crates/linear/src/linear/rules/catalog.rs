//! Rule identities, catalog metadata, operator parameter definitions, and offline replay judge
//! registrations for Linear change and access-request approval checks.

use super::result::{judge_access_tickets, judge_tickets, judge_tickets_v1};
use crate::{
    connector_contract::{
        Provider, RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        portable::Judge,
    },
    limits,
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters,
    },
};

/// Schema version recorded on [`super::Receipt`].
pub const SCHEMA_VERSION: u32 = 1;

/// Read-only Linear OAuth 2.0 scope required to read organization identity, teams, issues, state
/// history, and pull request attachments.
pub const READ_SCOPE: &str = "read";
/// Every Linear OAuth scope the connector uses; strictly read-only.
pub const SCOPES: [&str; 1] = [READ_SCOPE];

pub const RULE_ID: &str = "linear.change-and-access-approvals";
pub const RULE_VERSION_V1: &str = "linear.change-and-access-approvals@1";
pub const RULE_VERSION_V2: &str = "linear.change-and-access-approvals@2";
pub const RULE_VERSION: &str = "linear.change-and-access-approvals@3";
pub const ACCESS_RULE_ID: &str = "linear.access-request-approvals";
pub const ACCESS_RULE_VERSION: &str = "linear.access-request-approvals@1";
pub const SOURCE: &str = "Linear GraphQL API";
pub const COLLECTOR_VERSION_V1: &str = "linear-collector@1";
pub const COLLECTOR_VERSION: &str = "linear-collector@2";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Linear,
    permissions: &SCOPES,
    check_prefix: "linear-change-and-access-approvals",
    record_addressed: true,
    title: "Linear change approvals",
    statement: "Each sampled change issue in Linear has an independent approval state transition before implementation, or is an emergency change approved retrospectively within the operator's window.",
};

/// Keep exported @2 checks addressable without extending their exceptions to @3.
pub const RULE_V2: RuleIdentity = RuleIdentity {
    version: RULE_VERSION_V2,
    ..RULE
};

/// Historical `@1` rule identity retained for offline replay of previously exported bundles.
pub const RULE_V1: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION_V1,
    provider: Provider::Linear,
    permissions: &SCOPES,
    check_prefix: "linear-change-and-access-approvals",
    record_addressed: true,
    title: "Linear change and access request approvals",
    statement: "Each sampled change or access request in Linear has an approval state transition by someone other than the requester before its implemented state.",
};

/// Separate access-request approval rule reading only operator-filtered access-request issues.
pub const ACCESS_RULE: RuleIdentity = RuleIdentity {
    id: ACCESS_RULE_ID,
    version: ACCESS_RULE_VERSION,
    provider: Provider::Linear,
    permissions: &SCOPES,
    check_prefix: "linear-access-request-approvals",
    record_addressed: true,
    title: "Linear access request approvals",
    statement: "Each sampled access request in Linear has an approval state transition by someone other than the requester before access is granted.",
};

/// Current Linear rules evaluated by this connector.
pub const RULES: [RuleIdentity; 2] = [RULE, ACCESS_RULE];

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Implemented change issues in the operator-configured Linear teams within the audit period.",
    how_to_fix: "Require a workflow state transition into an operator-configured approved state by a Linear user other than the issue's assignees at approval and implementation (its creator when unassigned) before the issue enters an implemented state. For emergency changes approved afterwards, configure both emergency_label and retrospective_approval_days and ensure each labeled emergency issue receives an independent transition into an approved state within that window. When evidence is insufficient, configure a Linear API key created with Read permission only, or a read-only Linear OAuth 2.0 client_credentials app or access token with the read scope, verify the credentials belong to the configured organization and have access to every configured private team, ensure approved_states and implemented_states do not overlap, configure this test's settings, and run the check again.",
    versions: &[
        RuleVersion {
            version: RULE_VERSION,
            checks: "Reconstructs assignment from complete issue history at implementation and at each approval transition, including retrospective emergency approvals and reopened issues.",
            passes_when: "With complete reads, valid settings and at least one sampled implementation, every change has timely approval by someone independent of the assignees at both approval and implementation, using the creator at each unassigned point. Only labeled emergencies may use the configured retrospective window.",
            fails_when: "A sampled change was self-approved, implemented without approval, or approved too late for the applicable window.",
            insufficient_when: "Settings or evidence are incomplete, assignment changes conflict or coincide with approval, identity cannot be verified, an emergency approval is pending, or no implemented issue was sampled.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: RULE_VERSION_V2,
            checks: "Verifies that each sampled Linear change issue has an independent pre-implementation approval transition, or timely retrospective emergency approval within the configured window. Verifies the Linear organization urlKey and accessible teams (teams), lists active and archived issues in configured teams (issues), paginates labels where needed, applies emergency_label and retrospective_approval_days to post-implementation approvals on emergency issues (continuing to evaluate labeled emergency issues whose retrospective deadline falls within lookback_days when they did not already pass before the audit period), and reads per-issue workflow state transitions (IssueHistory) and sanitized pull request attachments (attachments) via read-only GraphQL queries.",
            passes_when: "All required settings are configured with disjoint approved and implemented states, the organization and all configured teams are accessible, every GraphQL listing and per-issue history/attachment read completed in full, at least one implemented issue was sampled in the audit period, and every sampled issue has an independent pre-implementation transition into an approved state or (when both emergency_label and retrospective_approval_days are configured) carries emergency_label and received an independent retrospective transition into an approved state within retrospective_approval_days of implementation.",
            fails_when: "At least one sampled issue was self-approved by its assignee (by its creator while it has no assignee), implemented without any transition into an approved workflow state, approved only after reaching an implemented workflow state without qualifying under emergency retrospective approval, or is a labeled emergency issue whose retrospective approval window expired without an independent approval transition.",
            insufficient_when: "Required test settings are unset or invalid, approved_states and implemented_states overlap, only one of emergency_label and retrospective_approval_days is set when evaluating an issue without pre-implementation approval, a labeled emergency issue is still inside its retrospective approval window awaiting independent approval, the API key, OAuth token or client secret file is unreadable, credentials are refused (HTTP 401 / AUTHENTICATION_ERROR / refused client_credentials grant), the organization urlKey does not match, a configured team is missing or private without token or app access, Linear returns HTTP 403 / FORBIDDEN, rate-limits requests (HTTP 429 / RATELIMITED), returns GraphQL errors or pagination gaps, requester or approver identity is missing, or zero implemented issues were sampled in the audit period.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: RULE_VERSION_V1,
            checks: "Verifies that each sampled Linear issue implemented within the audit period entered an approved workflow state by someone other than its creator before implementation. Verifies the Linear organization urlKey and accessible teams (teams), lists active and archived issues in configured teams (issues), paginates labels where needed, and reads per-issue workflow state transitions (IssueHistory) and sanitized pull request attachments (attachments) via read-only GraphQL queries.",
            passes_when: "All required settings are configured with disjoint approved and implemented states, the organization and all configured teams are accessible, every GraphQL listing and per-issue history/attachment read completed in full, at least one implemented issue was sampled in the audit period, and every sampled issue has an independent pre-implementation transition into an approved state.",
            fails_when: "At least one sampled issue was self-approved by its creator, implemented without any transition into an approved workflow state, or approved only after reaching an implemented workflow state.",
            insufficient_when: "Required test settings are unset or invalid, approved_states and implemented_states overlap, the API key, OAuth token or client secret file is unreadable, credentials are refused (HTTP 401 / AUTHENTICATION_ERROR / refused client_credentials grant), the organization urlKey does not match, a configured team is missing or private without token or app access, Linear returns HTTP 403 / FORBIDDEN, rate-limits requests (HTTP 429 / RATELIMITED), returns GraphQL errors or pagination gaps, requester or approver identity is missing, or zero implemented issues were sampled in the audit period.",
            ..RuleVersion::BASE
        },
    ],
};

pub const ACCESS_CATALOG: CatalogRule = CatalogRule {
    rule: ACCESS_RULE,
    resource_scope: "Granted access request issues in the operator-configured Linear teams within the audit period.",
    how_to_fix: "Require a workflow state transition into an operator-configured approved state by a Linear user other than the issue creator before the issue enters an access-granted state. When evidence is insufficient, configure a Linear API key created with Read permission only, or a read-only Linear OAuth 2.0 client_credentials app or access token with the read scope, verify the credentials belong to the configured organization and have access to every configured private team, ensure approved_states and granted_states do not overlap, configure this test's settings, and run the check again.",
    versions: &[RuleVersion {
        version: ACCESS_RULE_VERSION,
        checks: "Verifies that each sampled Linear access request entered an approved workflow state by someone other than its creator before reaching an access-granted state. Verifies the Linear organization urlKey and accessible teams (teams), lists active and archived issues in configured teams (issues), paginates labels where needed, and reads per-issue workflow state transitions (IssueHistory) via read-only GraphQL queries.",
        passes_when: "All required settings are configured with disjoint approved and access-granted workflow states, the organization and all configured teams are accessible, every GraphQL listing and per-issue history read completed in full, at least one granted access-request issue was sampled in the audit period, and every sampled issue has an independent pre-grant transition into an approved state.",
        fails_when: "At least one sampled access request was self-approved by its creator, reached an access-granted state without any transition into an approved workflow state, or entered an approved workflow state only after reaching an access-granted workflow state.",
        insufficient_when: "Required test settings are unset or invalid, approved_states and granted_states overlap, the API key, OAuth token or client secret file is unreadable, credentials are refused (HTTP 401 / AUTHENTICATION_ERROR / refused client_credentials grant), the organization urlKey does not match, a configured team is missing or private without token or app access, a configured label or state does not exist, Linear returns HTTP 403 / FORBIDDEN, rate-limits requests (HTTP 429 / RATELIMITED), returns GraphQL errors or pagination gaps, requester or approver identity is missing, or zero granted access-request issues were sampled in the audit period.",
        ..RuleVersion::BASE
    }],
};

/// Validates a Linear team key: ASCII letters, digits, underscores, or hyphens, bounded by
/// `limits::EXTERNAL_CODE_MAX` (64).
pub fn valid_team_key(value: &str) -> bool {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= limits::EXTERNAL_CODE_MAX
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'-'))
}

/// Linear team keys holding change issues. Starts unset.
pub const TEAM_KEYS: Parameter = Parameter {
    key: "team_keys",
    label: "Linear team keys",
    description: "Linear team keys holding change issues to inspect.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_team_key,
    name_hint: "Linear team key (for example ENG or SEC)",
    ignore_case: true,
};

/// Issue labels treated as change issues. Starts unset; confirming empty includes all issues in
/// the configured teams.
pub const TICKET_LABELS: Parameter = Parameter {
    key: "ticket_labels",
    label: "Change issue labels",
    description: "Linear issue label names to sample; confirm none to include every issue in the configured teams.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear label name (for example change)",
    ignore_case: true,
};

/// Workflow states that record approval of a change issue. Starts unset.
pub const APPROVED_STATES: Parameter = Parameter {
    key: "approved_states",
    label: "Approved workflow states",
    description: "Linear workflow state names representing approval prior to implementation; must not overlap with implemented_states.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear workflow state name (for example Approved)",
    ignore_case: true,
};

/// Workflow states representing implementation of a change issue. Starts unset.
pub const IMPLEMENTED_STATES: Parameter = Parameter {
    key: "implemented_states",
    label: "Implemented workflow states",
    description: "Linear workflow state names that mark a change issue as implemented; must not overlap with approved_states.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear workflow state name (for example Done or Deployed)",
    ignore_case: true,
};

/// Audit period in whole positive days (`1..=MAX_DAYS`). Starts unset.
pub const LOOKBACK_DAYS: Parameter = Parameter {
    key: "lookback_days",
    label: "Audit period in days",
    description: "Whole number of days back from the run time to sample implemented change issues.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

/// Linear issue label marking an emergency change eligible for retrospective approval.
/// Organization-specific, so it starts unset (no invented default).
pub const EMERGENCY_LABEL: Parameter = Parameter {
    key: "emergency_label",
    label: "Emergency change label",
    description: "Linear issue label marking an emergency change eligible for retrospective approval within retrospective_approval_days.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "emergency",
    ignore_case: true,
};

/// Whole days after implementation in which a labeled emergency issue must receive independent
/// retrospective approval. No published source states a universal value, so it starts unset.
pub const RETROSPECTIVE_APPROVAL_DAYS: Parameter = Parameter {
    key: "retrospective_approval_days",
    label: "Retrospective approval window",
    description: "Whole days after implementation in which a labeled emergency issue must receive independent retrospective approval.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Historical `@1` parameter list retained for offline replay of exported `@1` bundles.
pub const PARAMETERS_V1: RuleParameters = RuleParameters {
    rule_id: RULE_V1.id,
    parameters: &[
        TEAM_KEYS,
        TICKET_LABELS,
        APPROVED_STATES,
        IMPLEMENTED_STATES,
        LOOKBACK_DAYS,
    ],
};

/// All operator parameters of the Linear change approval rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        TEAM_KEYS,
        TICKET_LABELS,
        APPROVED_STATES,
        IMPLEMENTED_STATES,
        LOOKBACK_DAYS,
        EMERGENCY_LABEL,
        RETROSPECTIVE_APPROVAL_DAYS,
    ],
};

/// Linear team keys holding access requests. Starts unset.
pub const ACCESS_TEAM_KEYS: Parameter = Parameter {
    key: "team_keys",
    label: "Linear access request team keys",
    description: "Linear team keys holding access request issues to inspect.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_team_key,
    name_hint: "Linear team key (for example IT or SEC)",
    ignore_case: true,
};

/// Issue labels treated as access requests. Starts unset; confirming empty includes all issues
/// in the configured teams.
pub const ACCESS_TICKET_LABELS: Parameter = Parameter {
    key: "ticket_labels",
    label: "Access request issue labels",
    description: "Linear issue label names to sample as access requests; confirm none to include every issue in the configured teams.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear label name (for example access-request)",
    ignore_case: true,
};

/// Workflow states that record approval of an access request before access is granted. Starts
/// unset and must be disjoint from `granted_states`.
pub const ACCESS_APPROVED_STATES: Parameter = Parameter {
    key: "approved_states",
    label: "Approved workflow states",
    description: "Linear workflow state names representing approval prior to granting access; must not overlap with granted_states.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear workflow state name (for example Approved)",
    ignore_case: true,
};

/// Workflow states representing that access was granted or provisioned. Starts unset and must be
/// disjoint from `approved_states`.
pub const GRANTED_STATES: Parameter = Parameter {
    key: "granted_states",
    label: "Access granted workflow states",
    description: "Linear workflow state names that mark an access request as granted or provisioned; must not overlap with approved_states.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Linear workflow state name (for example Access Granted or Done)",
    ignore_case: true,
};

/// Audit period in whole positive days (`1..=MAX_DAYS`) for access requests. Starts unset.
pub const ACCESS_LOOKBACK_DAYS: Parameter = Parameter {
    key: "lookback_days",
    label: "Audit period in days",
    description: "Whole number of days back from the run time to sample granted access requests.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

/// All operator parameters of the Linear access-request approval rule.
pub const ACCESS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ACCESS_RULE.id,
    parameters: &[
        ACCESS_TEAM_KEYS,
        ACCESS_TICKET_LABELS,
        ACCESS_APPROVED_STATES,
        GRANTED_STATES,
        ACCESS_LOOKBACK_DAYS,
    ],
};

/// Explicit numeric bounds for `lookback_days` (`1..=MAX_DAYS`) on both Linear rules.
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: LOOKBACK_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: ACCESS_RULE.id,
        key: ACCESS_LOOKBACK_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
];

/// Offline replay judge for [`RULE`].
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_tickets,
};

/// The portable counts have the same shape as @3. Receipt replay uses the original identities.
pub const JUDGE_V2: Judge = Judge {
    rule_id: RULE_V2.id,
    rule_version: RULE_V2.version,
    judge: judge_tickets,
};

/// Historical offline replay judge for [`RULE_V1`].
pub const JUDGE_V1: Judge = Judge {
    rule_id: RULE_V1.id,
    rule_version: RULE_V1.version,
    judge: judge_tickets_v1,
};

/// Offline replay judge for [`ACCESS_RULE`].
pub const ACCESS_JUDGE: Judge = Judge {
    rule_id: ACCESS_RULE.id,
    rule_version: ACCESS_RULE.version,
    judge: judge_access_tickets,
};
