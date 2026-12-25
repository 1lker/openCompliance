//! Jira Cloud and Jira Service Management rule identities, catalog metadata, operator parameter
//! definitions, validators, and replay judges.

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

/// Read issues, status changelogs, and remote pull request links in Jira Cloud.
pub const WORK_SCOPE: &str = "read:jira-work";
/// Read Jira Service Management approval records on customer requests.
pub const SERVICEDESK_SCOPE: &str = "read:servicedesk-request";
/// Every Atlassian scope the connector uses; strictly read-only.
pub const SCOPES: [&str; 2] = [WORK_SCOPE, SERVICEDESK_SCOPE];
/// What the rules asked for before `read:jira-user`, which no call needs, was dropped.
const LEGACY_SCOPES: [&str; 3] = [WORK_SCOPE, SERVICEDESK_SCOPE, "read:jira-user"];

pub const RULE_ID: &str = "jira.change-and-access-approvals";
pub const RULE_VERSION_V1: &str = "jira.change-and-access-approvals@1";
pub const RULE_VERSION: &str = "jira.change-and-access-approvals@2";
pub const ACCESS_RULE_ID: &str = "jira.access-request-approvals";
pub const ACCESS_RULE_VERSION: &str = "jira.access-request-approvals@1";
pub const SOURCE: &str = "Jira Cloud and Jira Service Management API";
pub const COLLECTOR_VERSION: &str = "jira-collector@1";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Jira,
    permissions: &SCOPES,
    check_prefix: "jira-change-and-access-approvals",
    record_addressed: true,
    title: "Jira Cloud change approvals",
    statement: "Each sampled change ticket in Jira Cloud and Jira Service Management has an independent approval before implementation, or is an emergency change approved retrospectively within the operator's window.",
};

/// Historical `@1` rule identity retained for offline replay of previously exported bundles.
pub const RULE_V1: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION_V1,
    provider: Provider::Jira,
    permissions: &LEGACY_SCOPES,
    check_prefix: "jira-change-and-access-approvals",
    record_addressed: true,
    title: "Jira Cloud change and access request approvals",
    statement: "Each sampled change or access request in Jira Cloud and Jira Service Management has an approval by someone other than the requester before its implemented status.",
};

/// Separate access-request approval rule reading only operator-filtered access-request tickets.
pub const ACCESS_RULE: RuleIdentity = RuleIdentity {
    id: ACCESS_RULE_ID,
    version: ACCESS_RULE_VERSION,
    provider: Provider::Jira,
    permissions: &SCOPES,
    check_prefix: "jira-access-request-approvals",
    record_addressed: true,
    title: "Jira Cloud access request approvals",
    statement: "Each sampled access request in Jira Cloud and Jira Service Management has an approval by someone other than the requester before access is granted.",
};

/// Current Jira Cloud rules evaluated by this connector.
pub const RULES: [RuleIdentity; 2] = [RULE, ACCESS_RULE];

/// The current rules as earlier checks recorded them. Registered in
/// `test_catalog::replayable_rules()` so those checks still verify offline; no new check records
/// them.
pub const LEGACY_PERMISSION_RULES: [RuleIdentity; 2] = [
    RuleIdentity {
        permissions: &LEGACY_SCOPES,
        ..RULE
    },
    RuleIdentity {
        permissions: &LEGACY_SCOPES,
        ..ACCESS_RULE
    },
];

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Implemented change tickets in the operator-configured Jira Cloud projects within the audit period.",
    how_to_fix: "For Jira Service Management (service_desk) projects, require every JSM approval gate to be independently approved before tickets transition to an implemented status. For other Jira project types (such as Jira Software or Business), configure approved_statuses and require an independent workflow transition into an approved status before implementation. For emergency changes approved afterwards, configure both emergency_label and retrospective_approval_days and ensure each labeled emergency ticket receives independent approval within that window. When evidence is insufficient, grant the read-only Jira scopes needed for your project types (read:jira-work, plus read:servicedesk-request for service_desk projects), confirm Browse projects and issue security level access, configure this test's settings, and run the check again.",
    versions: &[
        RuleVersion {
            version: RULE_VERSION,
            checks: "Verifies that each sampled Jira change ticket has independent pre-implementation approval, or retrospective emergency approval within the configured window. Lists issues and labels in configured Jira Cloud projects (GET /rest/api/3/search/jql), reads native status transitions (GET /rest/api/3/issue/{key}/changelog), reads Jira Service Management approval records for service_desk projects (GET /rest/servicedeskapi/request/{key}/approval), evaluates workflow status transitions against approved_statuses for other project types, applies emergency_label and retrospective_approval_days to post-implementation approvals on emergency tickets (keeping labeled emergency tickets whose retrospective deadline falls within lookback_days evaluated past deadline expiration unless already approved before the audit period), and reads linked pull requests (GET /rest/api/3/issue/{key}/remotelink).",
            passes_when: "All required settings are configured (with approved_statuses disjoint from implemented_statuses), every listing, changelog, required approval, and remote link read completed in full (or Jira Issue Linking is disabled on the site), at least one implemented change ticket was sampled in the audit period, and every sampled ticket received independent pre-implementation approval under its project type's rule or (when both emergency_label and retrospective_approval_days are configured) carries emergency_label and received independent retrospective approval within retrospective_approval_days of implementation.",
            fails_when: "At least one sampled change ticket was self-approved by its requester, implemented without a completed independent approval (no approval recorded, pending, or unsuperseded declined gate on service_desk projects; no qualifying transition into approved_statuses on other projects), approved only after reaching an implemented status without qualifying under emergency retrospective approval, or is a labeled emergency ticket whose retrospective approval window closed (by deadline expiration within lookback_days or re-implementation) without independent approval.",
            insufficient_when: "Required test settings are unset, invalid, or overlapping (including approved_statuses unset when sampling non-service_desk projects, or only one of emergency_label and retrospective_approval_days set when evaluating a ticket without pre-implementation approval), a labeled emergency ticket is still inside its retrospective approval window awaiting independent approval, the token is unreadable or refused (HTTP 401), a required read scope is missing (HTTP 403), a configured project does not exist or is not visible to the account, a configured issue type or status does not exist, Jira rate-limits requests (HTTP 429) or is unavailable (including HTTP 404 on remote links or missing projectTypeKey), pagination is incomplete or inconsistent, a service_desk ticket returns HTTP 404 from the JSM approval endpoint, requester or approver identity is missing, or zero implemented change tickets were sampled in the audit period.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: RULE_VERSION_V1,
            checks: "Verifies that each sampled Jira ticket implemented within the audit period received independent approval before implementation. Lists issues in configured Jira Cloud projects (GET /rest/api/3/search/jql), reads native status transitions (GET /rest/api/3/issue/{key}/changelog), reads Jira Service Management approval records for service_desk projects (GET /rest/servicedeskapi/request/{key}/approval), evaluates workflow status transitions against approved_statuses for other project types, and reads linked pull requests (GET /rest/api/3/issue/{key}/remotelink).",
            passes_when: "All required settings are configured (with approved_statuses disjoint from implemented_statuses), every listing, changelog, required approval, and remote link read completed in full (or Jira Issue Linking is disabled on the site), at least one implemented ticket was sampled in the audit period, and every sampled ticket received independent pre-implementation approval under its project type's rule (every JSM approval gate independently approved for service_desk projects, or latest pre-implementation workflow transition into approved_statuses for other project types).",
            fails_when: "At least one sampled ticket was self-approved by its requester, implemented without a completed independent approval (no approval recorded, pending, or unsuperseded declined gate on service_desk projects; no qualifying transition into approved_statuses on other projects), or approved only after reaching an implemented status.",
            insufficient_when: "Required test settings are unset, invalid, or overlapping (including approved_statuses unset when sampling non-service_desk projects), the token is unreadable or refused (HTTP 401), a required read scope is missing (HTTP 403), a configured project does not exist or is not visible to the account, Jira rate-limits requests (HTTP 429) or is unavailable (including HTTP 404 on remote links or missing projectTypeKey), pagination is incomplete or inconsistent, a service_desk ticket returns HTTP 404 from the JSM approval endpoint, requester or approver identity is missing, or zero implemented tickets were sampled in the audit period.",
            ..RuleVersion::BASE
        },
    ],
};

pub const ACCESS_CATALOG: CatalogRule = CatalogRule {
    rule: ACCESS_RULE,
    resource_scope: "Granted access request tickets in the operator-configured Jira Cloud projects within the audit period.",
    how_to_fix: "For Jira Service Management (service_desk) projects, require every JSM approval gate to be independently approved before access-request tickets transition to an access-granted status. For other Jira project types (such as Jira Software or Business), configure approved_statuses and require an independent workflow transition into an approved status before access is granted. When evidence is insufficient, grant the read-only Jira scopes needed for your project types (read:jira-work, plus read:servicedesk-request for service_desk projects), confirm Browse projects and issue security level access, configure this test's settings with approved_statuses disjoint from granted_statuses, and run the check again.",
    versions: &[RuleVersion {
        version: ACCESS_RULE_VERSION,
        checks: "Verifies that each sampled Jira access request received independent approval by someone other than the requester before reaching an access-granted status. Lists issues in configured Jira Cloud projects (GET /rest/api/3/search/jql), reads native status transitions (GET /rest/api/3/issue/{key}/changelog), reads Jira Service Management approval records for service_desk projects (GET /rest/servicedeskapi/request/{key}/approval), and evaluates workflow status transitions against approved_statuses for other project types.",
        passes_when: "All required settings are configured with approved_statuses disjoint from granted_statuses, every listing, changelog, and required approval read completed in full, at least one granted access-request ticket was sampled in the audit period, and every sampled ticket received independent approval before reaching an access-granted status under its project type's rule (every JSM approval gate independently approved for service_desk projects, or latest pre-grant workflow transition into approved_statuses for other project types).",
        fails_when: "At least one sampled access request was self-approved by its requester, granted without a completed independent approval (no approval recorded, pending, or unsuperseded declined gate on service_desk projects; no qualifying transition into approved_statuses on other projects), or approved only after reaching an access-granted status.",
        insufficient_when: "Required test settings are unset, invalid, or overlapping (including approved_statuses unset when sampling non-service_desk projects), the token is unreadable or refused (HTTP 401), a required read scope is missing (HTTP 403), a configured project does not exist or is not visible to the account, a configured issue type or status does not exist, Jira rate-limits requests (HTTP 429) or is unavailable (including missing projectTypeKey), pagination is incomplete or inconsistent, a service_desk ticket returns HTTP 404 from the JSM approval endpoint, requester or approver identity is missing, or zero granted access-request tickets were sampled in the audit period.",
        ..RuleVersion::BASE
    }],
};

/// Validates a Jira project key: starts with an ASCII letter followed by ASCII letters, digits, or
/// underscores, bounded by `limits::EXTERNAL_CODE_MAX` (64).
pub fn valid_project_key(value: &str) -> bool {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= limits::EXTERNAL_CODE_MAX
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// Jira project keys containing change tickets. Starts unset.
pub const PROJECT_KEYS: Parameter = Parameter {
    key: "project_keys",
    label: "Jira project keys",
    description: "Jira Cloud project keys holding change tickets to inspect.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_project_key,
    name_hint: "Jira project key (for example CHG or IT)",
    ignore_case: true,
};

/// Validates a Jira issue type or workflow status name: admits non-empty printable names without
/// control characters or Unicode line/paragraph separators (`U+2028`, `U+2029`).
pub fn valid_jira_name(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && test_settings::any_name(value)
        && !value
            .chars()
            .any(|ch| matches!(ch, '\u{2028}' | '\u{2029}'))
}

/// Issue types treated as change tickets. Starts unset; confirming empty includes all issue types
/// in the configured projects.
pub const ISSUE_TYPES: Parameter = Parameter {
    key: "issue_types",
    label: "Change issue types",
    description: "Jira issue type names to sample; confirm none to include every issue type in the configured projects.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira issue type name (for example Change)",
    ignore_case: true,
};

/// Workflow statuses representing approval prior to implementation for non-Service Management
/// projects. Starts unset and must be disjoint from `implemented_statuses`.
pub const APPROVED_STATUSES: Parameter = Parameter {
    key: "approved_statuses",
    label: "Approved statuses",
    description: "Jira workflow status names representing approval prior to implementation for non-Service Management projects; must not overlap with implemented_statuses.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira workflow status name (for example Approved)",
    ignore_case: true,
};

/// Workflow statuses representing implementation of a change ticket. Starts unset.
pub const IMPLEMENTED_STATUSES: Parameter = Parameter {
    key: "implemented_statuses",
    label: "Implemented statuses",
    description: "Jira workflow status names that mark a change ticket as implemented.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira workflow status name (for example Done or Implemented)",
    ignore_case: true,
};

/// Audit period in whole positive days (`1..=MAX_DAYS`). Starts unset.
pub const LOOKBACK_DAYS: Parameter = Parameter {
    key: "lookback_days",
    label: "Audit period in days",
    description: "Whole number of days back from the run time to sample implemented change tickets.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

/// Jira issue label marking an emergency change eligible for retrospective approval.
/// Organization-specific, so it starts unset (no invented default).
pub const EMERGENCY_LABEL: Parameter = Parameter {
    key: "emergency_label",
    label: "Emergency change label",
    description: "Jira issue label marking an emergency change eligible for retrospective approval within retrospective_approval_days.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "emergency",
    ignore_case: true,
};

/// Whole days after implementation in which a labeled emergency ticket must receive independent
/// retrospective approval. No published source states a universal value, so it starts unset.
pub const RETROSPECTIVE_APPROVAL_DAYS: Parameter = Parameter {
    key: "retrospective_approval_days",
    label: "Retrospective approval window",
    description: "Whole days after implementation in which a labeled emergency ticket must receive independent retrospective approval.",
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
        PROJECT_KEYS,
        ISSUE_TYPES,
        APPROVED_STATUSES,
        IMPLEMENTED_STATUSES,
        LOOKBACK_DAYS,
    ],
};

/// All operator parameters of the Jira Cloud change approval rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        PROJECT_KEYS,
        ISSUE_TYPES,
        APPROVED_STATUSES,
        IMPLEMENTED_STATUSES,
        LOOKBACK_DAYS,
        EMERGENCY_LABEL,
        RETROSPECTIVE_APPROVAL_DAYS,
    ],
};

/// Jira project keys containing access requests. Starts unset.
pub const ACCESS_PROJECT_KEYS: Parameter = Parameter {
    key: "project_keys",
    label: "Jira access request project keys",
    description: "Jira Cloud project keys holding access request tickets to inspect.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_project_key,
    name_hint: "Jira project key (for example IT or SEC)",
    ignore_case: true,
};

/// Issue types treated as access requests. Starts unset; confirming empty includes all issue types
/// in the configured projects.
pub const ACCESS_ISSUE_TYPES: Parameter = Parameter {
    key: "issue_types",
    label: "Access request issue types",
    description: "Jira issue type names to sample as access requests; confirm none to include every issue type in the configured projects.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira issue type name (for example Access Request or Service Request)",
    ignore_case: true,
};

/// Workflow statuses representing approval prior to granting access for non-Service Management
/// projects. Starts unset and must be disjoint from `granted_statuses`.
pub const ACCESS_APPROVED_STATUSES: Parameter = Parameter {
    key: "approved_statuses",
    label: "Approved statuses",
    description: "Jira workflow status names representing approval prior to granting access for non-Service Management projects; must not overlap with granted_statuses.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira workflow status name (for example Approved)",
    ignore_case: true,
};

/// Workflow statuses representing that access was granted or provisioned. Starts unset and must be
/// disjoint from `approved_statuses`.
pub const GRANTED_STATUSES: Parameter = Parameter {
    key: "granted_statuses",
    label: "Access granted statuses",
    description: "Jira workflow status names that mark an access request as granted or provisioned; must not overlap with approved_statuses.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jira_name,
    name_hint: "Jira workflow status name (for example Access Granted or Done)",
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

/// All operator parameters of the Jira Cloud access-request approval rule.
pub const ACCESS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ACCESS_RULE.id,
    parameters: &[
        ACCESS_PROJECT_KEYS,
        ACCESS_ISSUE_TYPES,
        ACCESS_APPROVED_STATUSES,
        GRANTED_STATUSES,
        ACCESS_LOOKBACK_DAYS,
    ],
};

/// Explicit numeric bounds for `lookback_days` (`1..=MAX_DAYS`) on both Jira rules.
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
