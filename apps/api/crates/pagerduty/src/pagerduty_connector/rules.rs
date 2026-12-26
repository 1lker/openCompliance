//! PagerDuty compliance rules as pure functions of what one run read.
//!
//! Every run persists a full [`Receipt`] carrying normalized inputs and no secrets or tokens, and
//! every recorded check carries compact judged inputs so both [`Receipt::replay`] and portable
//! connector-check replay (`Bundle::replay_judged`) reproduce the exact verdict offline.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    Failure,
    auth::{
        SCOPE_AUDIT_RECORDS, SCOPE_ESCALATION_POLICIES, SCOPE_INCIDENT_REVIEWS, SCOPE_INCIDENTS,
        SCOPE_ONCALLS, SCOPE_PRIORITIES, SCOPE_SCHEDULES, SCOPE_SERVICES, SCOPE_USERS,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{
        self, Bounds, Control, Fixed, Kind, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings, Sourced,
    },
};

pub const SOURCE: &str = "PagerDuty REST API v2";
pub const COLLECTOR_VERSION: &str = "pagerduty-collector@1";

/// Documented default lookback window for `GET /incidents` (1 month = 30 days; maximum 6 months =
/// 180 days). Reference: <https://docs.pagerduty.com/developer/api/reference>
pub(crate) const DEFAULT_INCIDENT_LOOKBACK_DAYS: u16 = 30;
pub(crate) const MIN_INCIDENT_LOOKBACK_DAYS: u16 = 1;
pub(crate) const MAX_INCIDENT_LOOKBACK_DAYS: u16 = 180;

pub(crate) const SERVICE_ONCALL_COVERAGE_ID: &str = "pagerduty-service-oncall-coverage";
pub(crate) const SERVICE_ONCALL_COVERAGE_VERSION: &str = "pagerduty-service-oncall-coverage@1";

pub(crate) const INCIDENT_TIMINGS_ID: &str = "pagerduty-incident-acknowledgement-and-resolution";
pub(crate) const INCIDENT_TIMINGS_VERSION: &str =
    "pagerduty-incident-acknowledgement-and-resolution@1";

pub(crate) const POST_INCIDENT_REVIEWS_ID: &str = "pagerduty-post-incident-reviews-completed";
pub(crate) const POST_INCIDENT_REVIEWS_VERSION: &str =
    "pagerduty-post-incident-reviews-completed@1";

pub(crate) const AUDIT_TRAIL_ID: &str = "pagerduty-audit-trail-available";
pub(crate) const AUDIT_TRAIL_VERSION: &str = "pagerduty-audit-trail-available@1";

/// Read-only PagerDuty scopes needed by Rule 1 (`pagerduty-service-oncall-coverage`).
pub(crate) const SERVICE_ONCALL_SCOPES: [&str; 5] = [
    SCOPE_SERVICES,
    SCOPE_ESCALATION_POLICIES,
    SCOPE_SCHEDULES,
    SCOPE_ONCALLS,
    SCOPE_USERS,
];

/// Read-only PagerDuty scope needed by Rule 2
/// (`pagerduty-incident-acknowledgement-and-resolution`).
pub(crate) const INCIDENT_TIMINGS_SCOPES: [&str; 1] = [SCOPE_INCIDENTS];

/// Read-only PagerDuty scopes needed by Rule 3 (`pagerduty-post-incident-reviews-completed`).
pub(crate) const POST_INCIDENT_REVIEWS_SCOPES: [&str; 2] =
    [SCOPE_INCIDENTS, SCOPE_INCIDENT_REVIEWS];

/// Read-only PagerDuty scope needed by Rule 4 (`pagerduty-audit-trail-available`).
pub(crate) const AUDIT_TRAIL_SCOPES: [&str; 1] = [SCOPE_AUDIT_RECORDS];

pub const SERVICE_ONCALL_COVERAGE: RuleIdentity = RuleIdentity {
    id: SERVICE_ONCALL_COVERAGE_ID,
    version: SERVICE_ONCALL_COVERAGE_VERSION,
    provider: Provider::Pagerduty,
    permissions: &SERVICE_ONCALL_SCOPES,
    check_prefix: "pagerduty-service-oncall-coverage",
    record_addressed: true,
    title: "PagerDuty services have active on-call schedules and escalation policies",
    statement: "Every enabled PagerDuty service must reference an escalation policy with an active on-call schedule and at least one responder currently on call.",
};

pub const INCIDENT_TIMINGS: RuleIdentity = RuleIdentity {
    id: INCIDENT_TIMINGS_ID,
    version: INCIDENT_TIMINGS_VERSION,
    provider: Provider::Pagerduty,
    permissions: &INCIDENT_TIMINGS_SCOPES,
    check_prefix: "pagerduty-incident-acknowledgement-and-resolution",
    record_addressed: true,
    title: "PagerDuty incidents record acknowledgement and resolution times",
    statement: "Every resolved PagerDuty incident in the lookback window must record both acknowledgement and resolution timestamps, and every acknowledged incident must record an acknowledgement timestamp.",
};

pub const POST_INCIDENT_REVIEWS: RuleIdentity = RuleIdentity {
    id: POST_INCIDENT_REVIEWS_ID,
    version: POST_INCIDENT_REVIEWS_VERSION,
    provider: Provider::Pagerduty,
    permissions: &POST_INCIDENT_REVIEWS_SCOPES,
    check_prefix: "pagerduty-post-incident-reviews-completed",
    record_addressed: true,
    title: "PagerDuty major incidents have completed post-incident reviews and follow-ups",
    statement: "Every resolved major PagerDuty incident in the lookback window must have a completed post-incident review with all follow-up action items completed.",
};

pub const AUDIT_TRAIL: RuleIdentity = RuleIdentity {
    id: AUDIT_TRAIL_ID,
    version: AUDIT_TRAIL_VERSION,
    provider: Provider::Pagerduty,
    permissions: &AUDIT_TRAIL_SCOPES,
    check_prefix: "pagerduty-audit-trail-available",
    record_addressed: true,
    title: "PagerDuty account audit trail is enabled and readable",
    statement: "The connected PagerDuty account must include and allow reading the Audit Records API.",
};

/// Alias for the primary Stage 1 rule identity.
pub const RULE: RuleIdentity = SERVICE_ONCALL_COVERAGE;

/// Operator parameter controlling how many days of incidents and post-incident reviews each run
/// inspects. Defaults to PagerDuty's documented 30-day (1-month) default range; bounded to 1..=180
/// days (PagerDuty's documented 6-month maximum range on `GET /incidents`).
pub const INCIDENT_LOOKBACK_DAYS: Parameter = Parameter {
    key: "incident_lookback_days",
    label: "Incident lookback window",
    description: "Whole number of days of PagerDuty incidents to examine in each run (1 to 180 days).",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_INCIDENT_LOOKBACK_DAYS),
        source: "PagerDuty REST API v2 GET /incidents default range (1 month; maximum 6 months)",
        version: "https://docs.pagerduty.com/developer/api/reference",
    }),
    valid_name: test_settings::valid_days_in_range::<
        MIN_INCIDENT_LOOKBACK_DAYS,
        MAX_INCIDENT_LOOKBACK_DAYS,
    >,
    name_hint: "",
    ignore_case: false,
};

/// Optional operator parameter naming PagerDuty priority names (for example `P1` or `SEV1`) that
/// classify an incident as a major incident for post-incident review checks. When unset or
/// confirmed empty, the rule uses PagerDuty's built-in `urgency == "high"`.
pub const MAJOR_INCIDENT_PRIORITIES: Parameter = Parameter {
    key: "major_incident_priorities",
    label: "Major incident priorities",
    description: "PagerDuty priority names that classify resolved incidents as major incidents requiring a completed post-incident review and closed follow-ups. Leave unset or confirm none to use PagerDuty's built-in high urgency.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "PagerDuty priority name (for example P1 or SEV1)",
    ignore_case: true,
};

pub const INCIDENT_TIMINGS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: INCIDENT_TIMINGS.id,
    parameters: &[INCIDENT_LOOKBACK_DAYS],
};

pub const POST_INCIDENT_REVIEWS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: POST_INCIDENT_REVIEWS.id,
    parameters: &[INCIDENT_LOOKBACK_DAYS, MAJOR_INCIDENT_PRIORITIES],
};

/// Parameter definitions registered with `test_catalog::rule_parameters()`.
pub const PARAMETERS: [RuleParameters; 2] = [
    INCIDENT_TIMINGS_PARAMETERS,
    POST_INCIDENT_REVIEWS_PARAMETERS,
];

/// Explicit input bounds registered with `test_catalog::rule_parameter_inputs()`.
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: INCIDENT_TIMINGS.id,
        key: INCIDENT_LOOKBACK_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: MIN_INCIDENT_LOOKBACK_DAYS as u32,
                max: Some(MAX_INCIDENT_LOOKBACK_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: POST_INCIDENT_REVIEWS.id,
        key: INCIDENT_LOOKBACK_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: MIN_INCIDENT_LOOKBACK_DAYS as u32,
                max: Some(MAX_INCIDENT_LOOKBACK_DAYS as u32),
            }),
            options: &[],
        },
    },
];

pub const CATALOG_SERVICE_ONCALL_COVERAGE: CatalogRule = CatalogRule {
    rule: SERVICE_ONCALL_COVERAGE,
    resource_scope: "All enabled services in the connected PagerDuty account, joined with escalation policies, on-call schedules, active on-call assignments, and users.",
    how_to_fix: "Assign each listed PagerDuty service to an escalation policy that targets an on-call schedule with an active responder rotation right now, rather than leaving the policy without a schedule or paging only direct users. When evidence is insufficient, grant the read-only scopes (services.read, escalation_policies.read, schedules.read, oncalls.read, users.read) or a Read-only General Access API key and run the check again.",
    versions: &[RuleVersion {
        version: SERVICE_ONCALL_COVERAGE_VERSION,
        checks: "Checks that every enabled PagerDuty service has an active on-call schedule and responder. Reads GET /services, GET /escalation_policies, GET /schedules, GET /oncalls (at the run observation instant in UTC), and GET /users to verify each enabled service resolves to an escalation policy targeting a v2 or v3 shift-based schedule with at least one responder on call.",
        passes_when: "All five PagerDuty listings were read in full, at least one enabled service exists, and every enabled service has an escalation policy targeting an on-call schedule with at least one active on-call responder.",
        fails_when: "At least one enabled service that was read is missing its escalation policy, references an escalation policy with no valid on-call schedule (such as direct-user-only targets), or has no active on-call responder on its schedule at the observation time, and every listing that decides this for the service was read.",
        insufficient_when: "Credentials were refused or unreadable, a required scope was not granted, PagerDuty rate-limited requests beyond the retry budget, a listing truncated or exceeded PagerDuty's 10,000-record classic pagination ceiling, PagerDuty was unreachable or returned invalid data, or the account has zero enabled services, and no service that was read is known to fail.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG_INCIDENT_TIMINGS: CatalogRule = CatalogRule {
    rule: INCIDENT_TIMINGS,
    resource_scope: "All PagerDuty incidents created in the configured lookback window (default 30 days, range 1 to 180 days) and their overview log entries.",
    how_to_fix: "Ensure incidents are acknowledged before resolution so PagerDuty records both acknowledge_log_entry and resolve_log_entry timestamps on every resolved incident. When evidence is insufficient, grant incidents.read (or a Read-only General Access API key), verify the incident listing fits within PagerDuty's 10,000-record classic pagination ceiling by narrowing incident_lookback_days if needed, and run the check again.",
    versions: &[RuleVersion {
        version: INCIDENT_TIMINGS_VERSION,
        checks: "Checks that PagerDuty incidents record valid acknowledgement and resolution timestamps. Reads GET /incidents (time_zone=UTC, include[]=priorities) over the lookback window and GET /incidents/{id}/log_entries?is_overview=true for resolved incidents and acknowledged incidents without inline acknowledgements, verifying timestamps are present and ordered consistently.",
        passes_when: "The incident listing and required log entry reads completed in full with valid timestamp ordering, and every resolved incident records both acknowledgement and resolution timestamps while every acknowledged incident records an acknowledgement timestamp (0 incidents in a complete listing also passes). An incident merged into another one in the window is not judged on its own.",
        fails_when: "The log entries of every incident that was read were read too, and at least one resolved incident is missing an acknowledgement or resolution timestamp, or an acknowledged incident is missing an acknowledgement timestamp.",
        insufficient_when: "No incident that was read is known to fail and credentials were refused or unreadable, incidents.read was not granted, PagerDuty rate-limited requests beyond the retry budget, the incident listing or log entry fan-out truncated, timed out, or exceeded PagerDuty's 10,000-record ceiling, or PagerDuty returned an unknown status or impossible timestamp ordering (such as resolved_at before acknowledged_at).",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG_POST_INCIDENT_REVIEWS: CatalogRule = CatalogRule {
    rule: POST_INCIDENT_REVIEWS,
    resource_scope: "All resolved major PagerDuty incidents in the configured lookback window (high urgency by default, or matching operator-configured major_incident_priorities), joined with PagerDuty Post-Incident Reviews and follow-up action items.",
    how_to_fix: "Create and complete a Post-Incident Review (status completed with a completion timestamp) for each listed resolved major incident and complete every follow-up action item. If Post-Incident Reviews are not included on your PagerDuty plan, upgrade to a plan that includes Post-Incident Reviews or track reviews as manual evidence. When evidence is insufficient for missing scopes, grant incidents.read and incident_reviews.read and run the check again.",
    versions: &[RuleVersion {
        version: POST_INCIDENT_REVIEWS_VERSION,
        checks: "Checks that resolved major PagerDuty incidents have completed reviews and closed follow-ups. Reads GET /incidents, GET /incidents/reviews, and GET /incidents/reviews/action_items over the lookback window, verifying every resolved major incident (high urgency by default, or configured major_incident_priorities) has a completed Post-Incident Review and zero incomplete follow-up action items.",
        passes_when: "Incident, Post-Incident Review, and action-item listings all completed in full with consistent provider data, and every resolved major incident in the window has a completed review with all follow-up action items completed (0 resolved major incidents in complete listings also passes). A major incident merged into another resolved major one in the window needs no review of its own.",
        fails_when: "At least one resolved major incident that was read has no Post-Incident Review while every review was read, has a review that is not completed, or has one or more incomplete follow-up action items.",
        insufficient_when: "Post-Incident Reviews are not included on the connected PagerDuty plan (HTTP 402, error code 2014, or plan-gating 403), credentials were refused or unreadable, incidents.read or incident_reviews.read was not granted, a listing failed, truncated, looped, or timed out while no incident that was read is known to fail, PagerDuty has no priority of a name in major_incident_priorities, its priorities could not be read while no incident had one of those names, or PagerDuty returned conflicting duplicate reviews, an unrecognized review status, or impossible action-item counts.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG_AUDIT_TRAIL: CatalogRule = CatalogRule {
    rule: AUDIT_TRAIL,
    resource_scope: "The connected PagerDuty account's Admin Audit Records API (GET /audit/records, default 24-hour window).",
    how_to_fix: "If the Audit Records API is not included on your PagerDuty plan, upgrade to a plan that includes Audit Trail. If using a Scoped OAuth private app without audit_records.read, grant the optional audit_records.read scope (or authenticate with a Read-only General Access API key on a plan that includes Audit Trail) and run the check again.",
    versions: &[RuleVersion {
        version: AUDIT_TRAIL_VERSION,
        checks: "Checks that the PagerDuty account audit trail API is enabled and readable. Reads GET /audit/records with cursor pagination (using an isolated audit_records.read OAuth token request in OAuth mode so missing audit_records.read never blocks other PagerDuty checks) to verify the account audit trail is included on the plan and readable.",
        passes_when: "GET /audit/records completed cleanly to its final page, confirming the PagerDuty account audit trail is enabled and readable.",
        fails_when: "This check verifies audit trail plan availability and readability and does not emit a failed outcome.",
        insufficient_when: "Audit trail is not included on the connected PagerDuty plan (HTTP 402, error code 2014, or plan-gating 403), audit_records.read was not granted, credentials were refused or unreadable, PagerDuty rate-limited requests beyond the retry budget, cursor pagination failed or looped, or the API was unavailable.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 4] = [
    CATALOG_SERVICE_ONCALL_COVERAGE,
    CATALOG_INCIDENT_TIMINGS,
    CATALOG_POST_INCIDENT_REVIEWS,
    CATALOG_AUDIT_TRAIL,
];
pub const RULES: [RuleIdentity; 4] = [
    SERVICE_ONCALL_COVERAGE,
    INCIDENT_TIMINGS,
    POST_INCIDENT_REVIEWS,
    AUDIT_TRAIL,
];

/// Offline replay judge for [`SERVICE_ONCALL_COVERAGE`].
pub const JUDGE_SERVICE_ONCALL_COVERAGE: Judge = Judge {
    rule_id: SERVICE_ONCALL_COVERAGE.id,
    rule_version: SERVICE_ONCALL_COVERAGE.version,
    judge: judge_service_coverage,
};

/// Offline replay judge for [`INCIDENT_TIMINGS`].
pub const JUDGE_INCIDENT_TIMINGS: Judge = Judge {
    rule_id: INCIDENT_TIMINGS.id,
    rule_version: INCIDENT_TIMINGS.version,
    judge: judge_incident_timings,
};

/// Offline replay judge for [`POST_INCIDENT_REVIEWS`].
pub const JUDGE_POST_INCIDENT_REVIEWS: Judge = Judge {
    rule_id: POST_INCIDENT_REVIEWS.id,
    rule_version: POST_INCIDENT_REVIEWS.version,
    judge: judge_post_incident_reviews,
};

/// Offline replay judge for [`AUDIT_TRAIL`].
pub const JUDGE_AUDIT_TRAIL: Judge = Judge {
    rule_id: AUDIT_TRAIL.id,
    rule_version: AUDIT_TRAIL.version,
    judge: judge_audit_trail,
};

/// Alias for the Stage 1 replay judge.
pub const JUDGE: Judge = JUDGE_SERVICE_ONCALL_COVERAGE;
pub const JUDGES: [Judge; 4] = [
    JUDGE_SERVICE_ONCALL_COVERAGE,
    JUDGE_INCIDENT_TIMINGS,
    JUDGE_POST_INCIDENT_REVIEWS,
    JUDGE_AUDIT_TRAIL,
];

/// Why a PagerDuty REST API v2 listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceError {
    /// PagerDuty refused the API key or OAuth token (`401`, or error code `2006`/`2012`).
    Authentication,
    /// The API key or OAuth app lacks the scope required for this endpoint (`403`).
    ScopeDenied,
    /// The feature is not included in the account's PagerDuty plan (`402`, code `2014`, or plan-gating `403`).
    PlanNotIncluded,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A listing exceeded PagerDuty's 10,000-record classic ceiling, truncated below `total`,
    /// returned an empty page with `more: true`, looped on a cursor, or failed mid-pagination.
    PaginationGap,
    /// Network error, timeout, 404, or 5xx from PagerDuty.
    Unavailable,
    /// Unreadable JSON body or missing required response fields.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// Maps a PagerDuty [`SourceError`] to a contract [`CoverageReason`]. Expired or invalid
/// credentials (`Authentication`) never classify as `MissingPermission`; plan gating always
/// classifies as `OutOfLicence`.
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::PlanNotIncluded => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

pub(crate) fn failure_coverage_reason(failure: Failure) -> CoverageReason {
    match failure {
        Failure::RateLimited => CoverageReason::RateLimit,
        Failure::TokenRefused => CoverageReason::CredentialRefused,
        Failure::SecretUnreadable | Failure::TokenUnavailable => CoverageReason::SourceUnavailable,
    }
}

/// Derives connection health from the PagerDuty API outcome of a run.
pub fn run_health(inputs: &Inputs) -> HealthChange {
    if let Some(failure) = inputs.failure {
        return match failure {
            Failure::SecretUnreadable | Failure::TokenRefused => HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            Failure::RateLimited => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::RateLimit),
            },
            Failure::TokenUnavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
        };
    }

    let errors = inputs.source_errors();
    if errors.contains(&SourceError::Authentication) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if errors.contains(&SourceError::RateLimited) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        };
    }
    if errors.contains(&SourceError::ScopeDenied) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    if errors.contains(&SourceError::PaginationGap) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::PaginationGap),
        };
    }
    if errors.contains(&SourceError::Unavailable)
        || errors.contains(&SourceError::InvalidResponse)
        || errors.contains(&SourceError::ResponseTooLarge)
    {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }

    HealthChange {
        state: HealthState::Verified,
        reason: None,
    }
}

/// Check outcome stored on a PagerDuty assessment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutyOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub const fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::InsufficientEvidence => "insufficient_evidence",
        }
    }
}

/// Normalizes operator-configured PagerDuty priority names identically on store and offline
/// replay: trimmed, lowercased, blank entries removed, deduplicated, and sorted.
pub(crate) fn normalize_priority_names(names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Resolved `test_settings::Settings` for the parameterized PagerDuty rules in one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSettings {
    pub incident_timings: Settings,
    pub post_incident_reviews: Settings,
}

impl RuleSettings {
    pub fn defaults() -> Self {
        Self {
            incident_timings: Settings::defaults(INCIDENT_TIMINGS_PARAMETERS.parameters),
            post_incident_reviews: Settings::defaults(POST_INCIDENT_REVIEWS_PARAMETERS.parameters),
        }
    }

    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            incident_timings: test_settings::resolve(
                connection,
                workspace,
                &INCIDENT_TIMINGS_PARAMETERS,
            )
            .await?,
            post_incident_reviews: test_settings::resolve(
                connection,
                workspace,
                &POST_INCIDENT_REVIEWS_PARAMETERS,
            )
            .await?,
        })
    }

    pub fn parameters(&self) -> Parameters {
        Parameters::from_rule_settings(self)
    }

    /// Largest lookback window across Rule 2 and Rule 3 so one `/incidents` fetch covers both
    /// rules in full.
    pub fn fetch_lookback_days(&self) -> u16 {
        let timings = self
            .incident_timings
            .days(INCIDENT_LOOKBACK_DAYS.key)
            .unwrap_or(DEFAULT_INCIDENT_LOOKBACK_DAYS)
            .clamp(MIN_INCIDENT_LOOKBACK_DAYS, MAX_INCIDENT_LOOKBACK_DAYS);
        let reviews = self
            .post_incident_reviews
            .days(INCIDENT_LOOKBACK_DAYS.key)
            .unwrap_or(DEFAULT_INCIDENT_LOOKBACK_DAYS)
            .clamp(MIN_INCIDENT_LOOKBACK_DAYS, MAX_INCIDENT_LOOKBACK_DAYS);
        timings.max(reviews)
    }
}

/// Operator parameters resolved for PagerDuty rules (Rules 1 and 4 require none; Rules 2-3 use
/// `incident_lookback_days` and optional `major_incident_priorities`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyParameters)]
pub struct Parameters {
    /// Lookback window in days for Rule 2 incident acknowledgement and resolution (1-180, default 30).
    #[schema(required = true)]
    pub incident_lookback_days: Option<u16>,
    /// Lookback window in days for Rule 3 post-incident reviews (1-180, default 30).
    #[schema(required = true)]
    pub review_lookback_days: Option<u16>,
    /// Optional normalized major-incident priority names; null or empty uses PagerDuty's built-in
    /// `urgency == "high"`.
    #[schema(required = true)]
    pub major_incident_priorities: Option<Vec<String>>,
}

impl Parameters {
    pub fn from_rule_settings(settings: &RuleSettings) -> Self {
        let incident_lookback_days = settings.incident_timings.days(INCIDENT_LOOKBACK_DAYS.key);
        let review_lookback_days = settings
            .post_incident_reviews
            .days(INCIDENT_LOOKBACK_DAYS.key);
        let major_incident_priorities = settings
            .post_incident_reviews
            .names(MAJOR_INCIDENT_PRIORITIES.key)
            .map(|names| normalize_priority_names(&names));
        Self {
            incident_lookback_days,
            review_lookback_days,
            major_incident_priorities,
        }
    }
}

/// One PagerDuty service read from `GET /services`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Service {
    pub id: String,
    pub name: Option<String>,
    pub summary: Option<String>,
    pub status: String,
    pub escalation_policy_id: Option<String>,
    pub escalation_policy_summary: Option<String>,
}

/// One target inside an escalation policy rule (`schedule_reference`, `schedule_v3_reference`,
/// `user_reference`, etc.).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EscalationTarget {
    pub id: String,
    pub kind: String,
    pub summary: Option<String>,
}

/// One level of an escalation policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EscalationRule {
    pub targets: Vec<EscalationTarget>,
}

/// One PagerDuty escalation policy read from `GET /escalation_policies`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EscalationPolicy {
    pub id: String,
    pub name: Option<String>,
    pub summary: Option<String>,
    pub escalation_rules: Vec<EscalationRule>,
}

/// One PagerDuty v2 on-call schedule read from `GET /schedules`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Schedule {
    pub id: String,
    pub name: Option<String>,
    pub summary: Option<String>,
}

/// One active on-call assignment read from `GET /oncalls`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Oncall {
    pub escalation_policy_id: Option<String>,
    pub escalation_level: Option<u32>,
    pub schedule_id: Option<String>,
    pub schedule_summary: Option<String>,
    pub user_id: Option<String>,
    pub user_summary: Option<String>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
}

/// One PagerDuty user read from `GET /users`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct User {
    pub id: String,
    pub name: Option<String>,
    pub summary: Option<String>,
}

/// Inline acknowledgement entry returned on an open acknowledged PagerDuty incident.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IncidentAcknowledgement {
    pub at: DateTime<Utc>,
}

/// One overview log entry read from `GET /incidents/{id}/log_entries?is_overview=true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IncidentLogEntry {
    pub id: String,
    pub kind: String,
    pub created_at: DateTime<Utc>,
}

/// One PagerDuty incident read from `GET /incidents` and hydrated with overview log entry
/// timestamps (`acknowledge_log_entry` and `resolve_log_entry`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Incident {
    pub id: String,
    pub incident_number: Option<u64>,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub status: String,
    pub urgency: String,
    pub priority_name: Option<String>,
    pub priority_summary: Option<String>,
    pub service_id: Option<String>,
    pub service_summary: Option<String>,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub acknowledgements: Vec<IncidentAcknowledgement>,
    /// Earliest `acknowledge_log_entry` (or fallback `acknowledgement_log_entry`) timestamp from
    /// `GET /incidents/{id}/log_entries?is_overview=true`.
    pub log_acknowledged_at: Option<DateTime<Utc>>,
    /// Latest `resolve_log_entry` timestamp from `GET /incidents/{id}/log_entries?is_overview=true`.
    pub log_resolved_at: Option<DateTime<Utc>>,
    /// The incident this one was merged into, from `resolve_reason`. PagerDuty resolves a merged
    /// incident itself and the work goes on in the other one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
}

/// One PagerDuty Post-Incident Review read from `GET /incidents/reviews`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentReview {
    pub id: String,
    pub incident_id: String,
    pub status: String,
    pub completed_at: Option<DateTime<Utc>>,
    pub action_item_count: u32,
    pub completed_action_item_count: u32,
}

/// One PagerDuty Post-Incident Review follow-up action item read from
/// `GET /incidents/reviews/action_items`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionItem {
    pub id: String,
    pub incident_id: String,
    pub status: String,
    pub completed_at: Option<DateTime<Utc>>,
}

/// One PagerDuty Audit Record read from `GET /audit/records`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditRecord {
    pub id: String,
    pub execution_time: DateTime<Utc>,
}

/// Complete normalized PagerDuty inputs captured by one run (no secrets or tokens).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub window_from: Option<DateTime<Utc>>,
    pub failure: Option<Failure>,
    pub services: Vec<Service>,
    pub services_error: Option<SourceError>,
    pub escalation_policies: Vec<EscalationPolicy>,
    pub escalation_policies_error: Option<SourceError>,
    pub schedules: Vec<Schedule>,
    pub schedules_error: Option<SourceError>,
    pub oncalls: Vec<Oncall>,
    pub oncalls_error: Option<SourceError>,
    pub users: Vec<User>,
    pub users_error: Option<SourceError>,
    pub incidents: Vec<Incident>,
    pub incidents_error: Option<SourceError>,
    pub incident_logs_error: Option<SourceError>,
    /// The incidents whose log entries were not read, when `incident_logs_error` is set. Empty in
    /// evidence stored before this was recorded, which then decides nothing.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub incident_logs_unread: BTreeSet<String>,
    pub incident_reviews: Vec<IncidentReview>,
    pub reviews_error: Option<SourceError>,
    pub action_items: Vec<ActionItem>,
    pub action_items_error: Option<SourceError>,
    pub audit_records: Vec<AuditRecord>,
    pub audit_records_error: Option<SourceError>,
    /// The names of the account's priorities, read only when `major_incident_priorities` names one
    /// that no incident of the run has. `None` when they were not needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_names: Option<Vec<String>>,
    /// Why the names could not be read. It concerns one setting of one test, so it is no source
    /// error of the connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priorities_error: Option<SourceError>,
    pub missing_scopes: Vec<String>,
}

impl Inputs {
    pub fn empty(observed_at: DateTime<Utc>) -> Self {
        Self {
            observed_at,
            window_from: None,
            failure: None,
            services: Vec::new(),
            services_error: None,
            escalation_policies: Vec::new(),
            escalation_policies_error: None,
            schedules: Vec::new(),
            schedules_error: None,
            oncalls: Vec::new(),
            oncalls_error: None,
            users: Vec::new(),
            users_error: None,
            incidents: Vec::new(),
            incidents_error: None,
            incident_logs_error: None,
            incident_logs_unread: BTreeSet::new(),
            incident_reviews: Vec::new(),
            reviews_error: None,
            action_items: Vec::new(),
            action_items_error: None,
            audit_records: Vec::new(),
            audit_records_error: None,
            priority_names: None,
            priorities_error: None,
            missing_scopes: Vec::new(),
        }
    }

    /// All non-`None` source errors recorded across fetched PagerDuty endpoints.
    pub fn source_errors(&self) -> Vec<SourceError> {
        [
            self.services_error,
            self.escalation_policies_error,
            self.schedules_error,
            self.oncalls_error,
            self.users_error,
            self.incidents_error,
            self.incident_logs_error,
            self.reviews_error,
            self.action_items_error,
            self.audit_records_error,
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// Coverage status of one enabled PagerDuty service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutyServiceCoverageStatus)]
pub enum ServiceCoverageStatus {
    Covered,
    MissingEscalationPolicy,
    NoSchedule,
    NoActiveOncall,
}

/// Evaluation detail of one enabled PagerDuty service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyServiceCoverageRow)]
pub struct ServiceCoverageRow {
    pub service_id: String,
    pub service_name: String,
    pub service_status: String,
    pub status: ServiceCoverageStatus,
    #[schema(required = true)]
    pub escalation_policy_id: Option<String>,
    #[schema(required = true)]
    pub escalation_policy_name: Option<String>,
    #[schema(required = true)]
    pub schedule_id: Option<String>,
    #[schema(required = true)]
    pub schedule_name: Option<String>,
    #[schema(required = true)]
    pub current_responder_id: Option<String>,
    #[schema(required = true)]
    pub current_responder_name: Option<String>,
    pub reason: String,
}

/// Assessment of Rule 1 (`pagerduty-service-oncall-coverage`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyServiceCoverageAssessment)]
pub struct ServiceCoverageAssessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub total_services: u32,
    pub enabled_services: u32,
    pub disabled_services: u32,
    pub covered_services: u32,
    pub missing_escalation_policy_services: u32,
    pub no_schedule_services: u32,
    pub no_active_oncall_services: u32,
    pub services: Vec<ServiceCoverageRow>,
}

/// Compact replayable verdict facts attached to Rule 1's exported [`CheckResult`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceCoverageJudgedInputs {
    pub complete: bool,
    pub enabled_services: u32,
    pub covered_services: u32,
    pub failing_services: u32,
}

impl ServiceCoverageJudgedInputs {
    fn consistent(&self) -> bool {
        if !self.complete && self.failing_services == 0 {
            return self.enabled_services == 0 && self.covered_services == 0;
        }
        self.covered_services.checked_add(self.failing_services) == Some(self.enabled_services)
    }

    fn outcome(&self) -> ContractOutcome {
        if self.failing_services > 0 {
            ContractOutcome::Failed
        } else if !self.complete || self.enabled_services == 0 {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_service_coverage(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.all().is_empty() {
        return None;
    }
    let inputs = serde_json::from_value::<ServiceCoverageJudgedInputs>(judged.judged.clone())
        .ok()
        .filter(ServiceCoverageJudgedInputs::consistent)?;
    Some(inputs.outcome())
}

fn non_blank(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|text| !text.is_empty())
}

fn service_display_name(service: &Service) -> String {
    non_blank(service.name.as_deref())
        .or_else(|| non_blank(service.summary.as_deref()))
        .unwrap_or(&service.id)
        .to_owned()
}

fn policy_display_name(policy: &EscalationPolicy) -> String {
    non_blank(policy.name.as_deref())
        .or_else(|| non_blank(policy.summary.as_deref()))
        .unwrap_or(&policy.id)
        .to_owned()
}

fn schedule_display_name(schedule: &Schedule) -> String {
    non_blank(schedule.name.as_deref())
        .or_else(|| non_blank(schedule.summary.as_deref()))
        .unwrap_or(&schedule.id)
        .to_owned()
}

fn user_display_name(user: &User) -> String {
    non_blank(user.name.as_deref())
        .or_else(|| non_blank(user.summary.as_deref()))
        .unwrap_or(&user.id)
        .to_owned()
}

fn is_disabled_service(service: &Service) -> bool {
    service.status.trim().eq_ignore_ascii_case("disabled")
}

fn is_v2_schedule_target(kind: &str) -> bool {
    let trimmed = kind.trim();
    trimmed.eq_ignore_ascii_case("schedule") || trimmed.eq_ignore_ascii_case("schedule_reference")
}

fn is_v3_schedule_target(kind: &str) -> bool {
    kind.trim().eq_ignore_ascii_case("schedule_v3_reference")
}

fn is_oncall_active(oncall: &Oncall, observed_at: DateTime<Utc>) -> bool {
    oncall.start.is_none_or(|start| start <= observed_at)
        && oncall.end.is_none_or(|end| end > observed_at)
}

fn incomplete_service_coverage(
    coverage: Coverage,
) -> (ServiceCoverageAssessment, ServiceCoverageJudgedInputs) {
    (
        ServiceCoverageAssessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            total_services: 0,
            enabled_services: 0,
            disabled_services: 0,
            covered_services: 0,
            missing_escalation_policy_services: 0,
            no_schedule_services: 0,
            no_active_oncall_services: 0,
            services: Vec::new(),
        },
        ServiceCoverageJudgedInputs {
            complete: false,
            enabled_services: 0,
            covered_services: 0,
            failing_services: 0,
        },
    )
}

/// Evaluates Rule 1 (`pagerduty-service-oncall-coverage`) from normalized run inputs.
pub fn evaluate_service_coverage(
    inputs: &Inputs,
) -> (ServiceCoverageAssessment, ServiceCoverageJudgedInputs) {
    let rule_errors = [
        inputs.services_error,
        inputs.escalation_policies_error,
        inputs.schedules_error,
        inputs.oncalls_error,
        inputs.users_error,
    ];
    if inputs.failure.is_some() || rule_errors.iter().any(Option::is_some) {
        let observed_any = !inputs.services.is_empty()
            || !inputs.escalation_policies.is_empty()
            || !inputs.schedules.is_empty()
            || !inputs.oncalls.is_empty()
            || !inputs.users.is_empty();
        let mut coverage = Coverage::complete();
        if let Some(failure) = inputs.failure {
            coverage = coverage.and(observed_any, failure_coverage_reason(failure));
        }
        for error in rule_errors.into_iter().flatten() {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if inputs.failure.is_none() {
            let (read, judged) = evaluate_read_services(&services_known_in_full(inputs));
            if read.outcome == Outcome::Failed {
                return (
                    ServiceCoverageAssessment {
                        coverage: coverage.state(),
                        coverage_reasons: coverage.reasons().to_vec(),
                        ..read
                    },
                    ServiceCoverageJudgedInputs {
                        complete: false,
                        ..judged
                    },
                );
            }
        }
        return incomplete_service_coverage(coverage);
    }
    evaluate_read_services(inputs)
}

/// The run's inputs with only the services whose result the unread rest of a listing cannot
/// change. One of them that fails is a failure whatever was not read.
fn services_known_in_full(inputs: &Inputs) -> Inputs {
    let policies: BTreeMap<&str, &EscalationPolicy> = inputs
        .escalation_policies
        .iter()
        .map(|policy| (policy.id.as_str(), policy))
        .collect();
    let schedules: BTreeSet<&str> = inputs
        .schedules
        .iter()
        .map(|schedule| schedule.id.as_str())
        .collect();
    let mut known = inputs.clone();
    known.services.retain(|service| {
        let Some(policy_id) = service.escalation_policy_id.as_deref() else {
            return true;
        };
        let Some(policy) = policies.get(policy_id) else {
            return inputs.escalation_policies_error.is_none();
        };
        let mut targets = policy
            .escalation_rules
            .iter()
            .flat_map(|rule| &rule.targets)
            .filter(|target| !target.id.trim().is_empty());
        let schedules_known = inputs.schedules_error.is_none()
            || targets.clone().all(|target| {
                !is_v2_schedule_target(&target.kind) || schedules.contains(target.id.trim())
            });
        let has_schedule = targets.any(|target| {
            is_v3_schedule_target(&target.kind)
                || is_v2_schedule_target(&target.kind) && schedules.contains(target.id.trim())
        });
        schedules_known && (inputs.oncalls_error.is_none() || !has_schedule)
    });
    known
}

/// Judges the services in `inputs`, whose listings are taken as complete.
fn evaluate_read_services(
    inputs: &Inputs,
) -> (ServiceCoverageAssessment, ServiceCoverageJudgedInputs) {
    let mut total_services: u32 = 0;
    let mut disabled_services: u32 = 0;
    let mut enabled: Vec<(&Service, String)> = Vec::new();
    for service in &inputs.services {
        let Some(next_total) = total_services.checked_add(1) else {
            return incomplete_service_coverage(Coverage::interrupted(
                true,
                CoverageReason::SourceUnavailable,
            ));
        };
        total_services = next_total;
        if is_disabled_service(service) {
            let Some(next_disabled) = disabled_services.checked_add(1) else {
                return incomplete_service_coverage(Coverage::interrupted(
                    true,
                    CoverageReason::SourceUnavailable,
                ));
            };
            disabled_services = next_disabled;
        } else {
            enabled.push((service, service_display_name(service)));
        }
    }

    let Ok(enabled_services) = u32::try_from(enabled.len()) else {
        return incomplete_service_coverage(Coverage::interrupted(
            true,
            CoverageReason::SourceUnavailable,
        ));
    };

    // Zero enabled services with complete listings: obey portable.rs:212 by pairing
    // Coverage::complete() (empty reasons) with Outcome::InsufficientEvidence.
    if enabled_services == 0 {
        let complete = Coverage::complete();
        return (
            ServiceCoverageAssessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: complete.state(),
                coverage_reasons: complete.reasons().to_vec(),
                total_services,
                enabled_services: 0,
                disabled_services,
                covered_services: 0,
                missing_escalation_policy_services: 0,
                no_schedule_services: 0,
                no_active_oncall_services: 0,
                services: Vec::new(),
            },
            ServiceCoverageJudgedInputs {
                complete: true,
                enabled_services: 0,
                covered_services: 0,
                failing_services: 0,
            },
        );
    }

    enabled.sort_by(|(svc_a, name_a), (svc_b, name_b)| {
        (
            name_a.to_ascii_lowercase(),
            name_a.as_str(),
            svc_a.id.as_str(),
        )
            .cmp(&(
                name_b.to_ascii_lowercase(),
                name_b.as_str(),
                svc_b.id.as_str(),
            ))
    });

    let policies_by_id: BTreeMap<&str, &EscalationPolicy> = inputs
        .escalation_policies
        .iter()
        .map(|policy| (policy.id.as_str(), policy))
        .collect();
    let schedules_by_id: BTreeMap<&str, &Schedule> = inputs
        .schedules
        .iter()
        .map(|schedule| (schedule.id.as_str(), schedule))
        .collect();
    let users_by_id: BTreeMap<&str, &User> = inputs
        .users
        .iter()
        .map(|user| (user.id.as_str(), user))
        .collect();

    let mut rows = Vec::with_capacity(enabled.len());
    let mut covered_services: u32 = 0;
    let mut missing_escalation_policy_services: u32 = 0;
    let mut no_schedule_services: u32 = 0;
    let mut no_active_oncall_services: u32 = 0;

    for (service, service_name) in enabled {
        let policy = service
            .escalation_policy_id
            .as_deref()
            .and_then(|id| policies_by_id.get(id).copied());

        let Some(policy) = policy else {
            let Some(next) = missing_escalation_policy_services.checked_add(1) else {
                return incomplete_service_coverage(Coverage::interrupted(
                    true,
                    CoverageReason::SourceUnavailable,
                ));
            };
            missing_escalation_policy_services = next;
            rows.push(ServiceCoverageRow {
                service_id: service.id.clone(),
                service_name,
                service_status: service.status.clone(),
                status: ServiceCoverageStatus::MissingEscalationPolicy,
                escalation_policy_id: service.escalation_policy_id.clone(),
                escalation_policy_name: service.escalation_policy_summary.clone(),
                schedule_id: None,
                schedule_name: None,
                current_responder_id: None,
                current_responder_name: None,
                reason: match service.escalation_policy_id.as_deref() {
                    Some(id) => {
                        format!("Escalation policy {id} was not found in the PagerDuty account.")
                    }
                    None => "Service has no escalation policy assigned.".to_owned(),
                },
            });
            continue;
        };

        let policy_name = policy_display_name(policy);
        let mut valid_schedules: Vec<(&str, String)> = Vec::new();
        let mut valid_schedule_ids: BTreeSet<&str> = BTreeSet::new();
        for rule in &policy.escalation_rules {
            for target in &rule.targets {
                let target_id = target.id.trim();
                if target_id.is_empty() {
                    continue;
                }
                if is_v2_schedule_target(&target.kind) {
                    if let Some(schedule) = schedules_by_id.get(target_id)
                        && valid_schedule_ids.insert(target_id)
                    {
                        valid_schedules.push((target_id, schedule_display_name(schedule)));
                    }
                } else if is_v3_schedule_target(&target.kind)
                    && valid_schedule_ids.insert(target_id)
                {
                    let display = schedules_by_id
                        .get(target_id)
                        .copied()
                        .map(schedule_display_name)
                        .or_else(|| non_blank(target.summary.as_deref()).map(str::to_owned))
                        .unwrap_or_else(|| target_id.to_owned());
                    valid_schedules.push((target_id, display));
                }
            }
        }

        if valid_schedules.is_empty() {
            let Some(next) = no_schedule_services.checked_add(1) else {
                return incomplete_service_coverage(Coverage::interrupted(
                    true,
                    CoverageReason::SourceUnavailable,
                ));
            };
            no_schedule_services = next;
            rows.push(ServiceCoverageRow {
                service_id: service.id.clone(),
                service_name,
                service_status: service.status.clone(),
                status: ServiceCoverageStatus::NoSchedule,
                escalation_policy_id: Some(policy.id.clone()),
                escalation_policy_name: Some(policy_name.clone()),
                schedule_id: None,
                schedule_name: None,
                current_responder_id: None,
                current_responder_name: None,
                reason: format!(
                    "Escalation policy {policy_name} has no valid on-call schedule target (for example, it pages only direct users or references a removed schedule)."
                ),
            });
            continue;
        }

        let mut matching_oncalls: Vec<&Oncall> = inputs
            .oncalls
            .iter()
            .filter(|oncall| {
                oncall.escalation_policy_id.as_deref() == Some(policy.id.as_str())
                    && oncall
                        .schedule_id
                        .as_deref()
                        .is_some_and(|sid| valid_schedule_ids.contains(sid))
                    && non_blank(oncall.user_id.as_deref()).is_some()
                    && is_oncall_active(oncall, inputs.observed_at)
            })
            .collect();
        matching_oncalls.sort_by(|a, b| {
            (
                a.escalation_level.unwrap_or(u32::MAX),
                a.schedule_id.as_deref().unwrap_or(""),
                a.user_id.as_deref().unwrap_or(""),
            )
                .cmp(&(
                    b.escalation_level.unwrap_or(u32::MAX),
                    b.schedule_id.as_deref().unwrap_or(""),
                    b.user_id.as_deref().unwrap_or(""),
                ))
        });

        let Some(active) = matching_oncalls.first().copied() else {
            let Some(next) = no_active_oncall_services.checked_add(1) else {
                return incomplete_service_coverage(Coverage::interrupted(
                    true,
                    CoverageReason::SourceUnavailable,
                ));
            };
            no_active_oncall_services = next;
            let (first_schedule_id, first_schedule_name) = &valid_schedules[0];
            rows.push(ServiceCoverageRow {
                service_id: service.id.clone(),
                service_name,
                service_status: service.status.clone(),
                status: ServiceCoverageStatus::NoActiveOncall,
                escalation_policy_id: Some(policy.id.clone()),
                escalation_policy_name: Some(policy_name.clone()),
                schedule_id: Some((*first_schedule_id).to_owned()),
                schedule_name: Some(first_schedule_name.clone()),
                current_responder_id: None,
                current_responder_name: None,
                reason: format!(
                    "Escalation policy {policy_name} targets schedule {first_schedule_name}, but no active responder is currently on call."
                ),
            });
            continue;
        };

        let Some(next) = covered_services.checked_add(1) else {
            return incomplete_service_coverage(Coverage::interrupted(
                true,
                CoverageReason::SourceUnavailable,
            ));
        };
        covered_services = next;

        let schedule_id = active.schedule_id.clone().unwrap_or_default();
        let schedule_name = schedules_by_id
            .get(schedule_id.as_str())
            .copied()
            .map(schedule_display_name)
            .or_else(|| non_blank(active.schedule_summary.as_deref()).map(str::to_owned))
            .or_else(|| {
                valid_schedules
                    .iter()
                    .find(|(id, _)| *id == schedule_id.as_str())
                    .map(|(_, name)| name.clone())
            })
            .unwrap_or_else(|| schedule_id.clone());
        let responder_id = active
            .user_id
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        let responder_name = users_by_id
            .get(responder_id.as_str())
            .copied()
            .map(user_display_name)
            .or_else(|| non_blank(active.user_summary.as_deref()).map(str::to_owned))
            .unwrap_or_else(|| responder_id.clone());

        rows.push(ServiceCoverageRow {
            service_id: service.id.clone(),
            service_name,
            service_status: service.status.clone(),
            status: ServiceCoverageStatus::Covered,
            escalation_policy_id: Some(policy.id.clone()),
            escalation_policy_name: Some(policy_name.clone()),
            schedule_id: Some(schedule_id),
            schedule_name: Some(schedule_name.clone()),
            current_responder_id: Some(responder_id),
            current_responder_name: Some(responder_name.clone()),
            reason: format!(
                "Covered by escalation policy {policy_name}, schedule {schedule_name}, current responder {responder_name}."
            ),
        });
    }

    let failing_services = missing_escalation_policy_services
        .checked_add(no_schedule_services)
        .and_then(|sum| sum.checked_add(no_active_oncall_services));
    let Some(failing_services) = failing_services else {
        return incomplete_service_coverage(Coverage::interrupted(
            true,
            CoverageReason::SourceUnavailable,
        ));
    };
    if covered_services.checked_add(failing_services) != Some(enabled_services) {
        return incomplete_service_coverage(Coverage::interrupted(
            true,
            CoverageReason::SourceUnavailable,
        ));
    }

    let outcome = if failing_services > 0 {
        Outcome::Failed
    } else {
        Outcome::Passed
    };
    let complete = Coverage::complete();
    (
        ServiceCoverageAssessment {
            outcome,
            coverage: complete.state(),
            coverage_reasons: complete.reasons().to_vec(),
            total_services,
            enabled_services,
            disabled_services,
            covered_services,
            missing_escalation_policy_services,
            no_schedule_services,
            no_active_oncall_services,
            services: rows,
        },
        ServiceCoverageJudgedInputs {
            complete: true,
            enabled_services,
            covered_services,
            failing_services,
        },
    )
}

fn service_error_detail(inputs: &Inputs) -> String {
    if let Some(failure) = inputs.failure {
        return match failure {
            Failure::SecretUnreadable => {
                "The PagerDuty credential file on the server could not be read or held no usable secret, so services and on-call schedules could not be read."
                    .to_owned()
            }
            Failure::TokenRefused => {
                "PagerDuty refused the OAuth client credentials, so services and on-call schedules could not be read."
                    .to_owned()
            }
            Failure::RateLimited => {
                "PagerDuty rate-limited OAuth token requests beyond the retry budget, so services and on-call schedules could not be read."
                    .to_owned()
            }
            Failure::TokenUnavailable => {
                "PagerDuty's OAuth token endpoint was unavailable, so services and on-call schedules could not be read."
                    .to_owned()
            }
        };
    }

    let failed: Vec<(&str, SourceError)> = [
        ("services", inputs.services_error),
        ("escalation policies", inputs.escalation_policies_error),
        ("schedules", inputs.schedules_error),
        ("on-calls", inputs.oncalls_error),
        ("users", inputs.users_error),
    ]
    .into_iter()
    .filter_map(|(name, err)| err.map(|error| (name, error)))
    .collect();

    if failed.is_empty() {
        return "PagerDuty service on-call listings were incomplete.".to_owned();
    }

    let parts: Vec<String> = failed
        .into_iter()
        .map(|(name, error)| match error {
            SourceError::Authentication => {
                format!("{name}: credentials were refused by PagerDuty")
            }
            SourceError::ScopeDenied => format!("{name}: required read scope was not granted"),
            SourceError::PlanNotIncluded => format!("{name}: not included on this PagerDuty plan"),
            SourceError::RateLimited => format!("{name}: rate-limited beyond the retry budget"),
            SourceError::PaginationGap => format!(
                "{name}: listing did not complete (pagination gap or 10,000-record ceiling)"
            ),
            SourceError::Unavailable => format!("{name}: PagerDuty API was unavailable"),
            SourceError::InvalidResponse => {
                format!("{name}: PagerDuty returned an unreadable response")
            }
            SourceError::ResponseTooLarge => format!(
                "{name}: {}",
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ),
        })
        .collect();
    format!(
        "Could not complete all PagerDuty service on-call listings: {}.",
        parts.join("; ")
    )
}

fn service_observation(row: &ServiceCoverageRow, observed_at: DateTime<Utc>) -> Observation {
    let status_label = match row.status {
        ServiceCoverageStatus::Covered => "covered",
        ServiceCoverageStatus::MissingEscalationPolicy => "missing escalation policy",
        ServiceCoverageStatus::NoSchedule => "no on-call schedule",
        ServiceCoverageStatus::NoActiveOncall => "no active on-call responder",
    };
    Observation {
        key: format!("service-{}", row.service_id),
        label: format!("Service {}", row.service_name),
        detail: format!(
            "Status {}; coverage {}; escalation policy {}; schedule {}; responder {}. {}",
            row.service_status,
            status_label,
            row.escalation_policy_name
                .as_deref()
                .or(row.escalation_policy_id.as_deref())
                .unwrap_or("none"),
            row.schedule_name
                .as_deref()
                .or(row.schedule_id.as_deref())
                .unwrap_or("none"),
            row.current_responder_name
                .as_deref()
                .or(row.current_responder_id.as_deref())
                .unwrap_or("none"),
            row.reason,
        ),
        source: format!("{SOURCE}, service {}", row.service_id),
        observed_at,
    }
}

/// Says beside a failure what could not be read, since more may fail there.
fn incomplete_reading_observation(detail: String, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: "incomplete-reading".to_owned(),
        label: "Not read in full".to_owned(),
        detail: format!("{detail} The counts cover only what was read and could be judged."),
        source: SOURCE.to_owned(),
        observed_at,
    }
}

// The service or incident the rule judged, matched by ID and named by its title, never by a responder.
fn failing_resources<'a>(
    outcome: Outcome,
    coverage: CoverageState,
    kind: &str,
    failures: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<Vec<FailingResource>> {
    if outcome != Outcome::Failed || coverage != CoverageState::Complete {
        return None;
    }
    failures
        .map(|(id, name)| {
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return None;
            }
            Some(FailingResource::named_or_id(
                format!("{kind}/{id}"),
                Some(name),
                id,
            ))
        })
        .collect()
}

/// Builds the portable [`CheckResult`] for Rule 1 (`pagerduty-service-oncall-coverage`), attaching
/// compact `.with_judged(...)` on every run and binary-searching per-service observations so the
/// exported bundle stays within `portable::MAX_BYTES` (64 KiB).
pub fn service_coverage_result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &ServiceCoverageAssessment,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let (_, judged_inputs) = evaluate_service_coverage(inputs);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();

    let resources = failing_resources(
        assessment.outcome,
        assessment.coverage,
        "service",
        assessment
            .services
            .iter()
            .filter(|row| row.status != ServiceCoverageStatus::Covered)
            .map(|row| (row.service_id.as_str(), row.service_name.as_str())),
    );

    // The test skips disabled services: a pass proves nothing about one that failed before.
    let disabled: Vec<String> = inputs
        .services
        .iter()
        .filter(|service| is_disabled_service(service))
        .map(|service| format!("service/{}", service.id))
        .collect();

    let undecided = !judged_inputs.complete && assessment.outcome != Outcome::Failed;
    let summary_detail = if undecided {
        service_error_detail(inputs)
    } else if assessment.enabled_services == 0 {
        format!(
            "0 enabled services found in the PagerDuty account ({} disabled); at least one enabled service is required to judge on-call coverage.",
            assessment.disabled_services
        )
    } else {
        format!(
            "{} of {} enabled PagerDuty services have an escalation policy, on-call schedule, and active responder; {} missing escalation policy, {} without a schedule, {} without an active responder ({} disabled services excluded).",
            assessment.covered_services,
            assessment.enabled_services,
            assessment.missing_escalation_policy_services,
            assessment.no_schedule_services,
            assessment.no_active_oncall_services,
            assessment.disabled_services,
        )
    };

    let mut facts = vec![Observation {
        key: "services".to_owned(),
        label: "PagerDuty services".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if !judged_inputs.complete {
        if !undecided {
            facts.push(incomplete_reading_observation(
                service_error_detail(inputs),
                finished_at,
            ));
        }
        let missing_scopes: BTreeSet<&str> = inputs
            .missing_scopes
            .iter()
            .map(String::as_str)
            .filter(|scope| SERVICE_ONCALL_SCOPES.contains(scope))
            .collect();
        for scope in missing_scopes {
            facts.push(Observation {
                key: format!("scope-{scope}"),
                label: "Scope not granted".to_owned(),
                detail: format!("PagerDuty refused the listing that requires the {scope} scope."),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
    }

    let mut listed: Vec<&ServiceCoverageRow> = assessment.services.iter().collect();
    listed.sort_by_key(|row| match row.status {
        ServiceCoverageStatus::Covered => 1,
        ServiceCoverageStatus::MissingEscalationPolicy
        | ServiceCoverageStatus::NoSchedule
        | ServiceCoverageStatus::NoActiveOncall => 0,
    });

    let description = if undecided {
        "PagerDuty service on-call coverage could not be judged because one or more PagerDuty listings were incomplete."
            .to_owned()
    } else if assessment.enabled_services == 0 {
        "PagerDuty service on-call coverage has insufficient evidence because the account has 0 enabled services."
            .to_owned()
    } else {
        format!(
            "PagerDuty service on-call coverage of {} enabled services.",
            assessment.enabled_services
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|row| service_observation(row, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "services-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more services are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: SERVICE_ONCALL_COVERAGE,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec![
                        "services".to_owned(),
                        "escalation_policies".to_owned(),
                        "schedules".to_owned(),
                        "oncalls".to_owned(),
                        "users".to_owned(),
                    ],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_failing_resources(resources.clone())
        .passing_over(disabled.clone())
        .with_judged(judged.clone())
    };

    let whole = keeping(listed.len());
    if listed.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, listed.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    portable::without_unfit_resources(workspace, keeping(fitting))
}

fn incident_display_title(incident: &Incident) -> String {
    non_blank(incident.title.as_deref())
        .or_else(|| non_blank(incident.summary.as_deref()))
        .unwrap_or(&incident.id)
        .to_owned()
}

fn incident_priority_label(incident: &Incident) -> Option<String> {
    non_blank(incident.priority_name.as_deref())
        .or_else(|| non_blank(incident.priority_summary.as_deref()))
        .map(str::to_owned)
}

fn is_major_incident(incident: &Incident, major_priorities: Option<&BTreeSet<&str>>) -> bool {
    match major_priorities {
        Some(priorities) if !priorities.is_empty() => incident_priority_label(incident)
            .is_some_and(|label| priorities.contains(label.to_ascii_lowercase().as_str())),
        _ => incident.urgency.trim().eq_ignore_ascii_case("high"),
    }
}

fn format_timestamp(ts: Option<DateTime<Utc>>) -> String {
    ts.map_or_else(
        || "none".to_owned(),
        |dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
}

fn dedup_incidents(incidents: &[Incident]) -> Vec<&Incident> {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(incidents.len());
    for incident in incidents {
        if seen.insert(incident.id.as_str()) {
            unique.push(incident);
        }
    }
    unique
}

/// The resolved incidents that were merged into one of `judged`, which answers for them. One
/// merged into an incident that is not judged itself stays and is judged on its own.
fn merged_into_judged(judged: &[&Incident]) -> BTreeSet<String> {
    let ids: BTreeSet<&str> = judged.iter().map(|incident| incident.id.as_str()).collect();
    judged
        .iter()
        .filter(|incident| incident.status.trim().eq_ignore_ascii_case("resolved"))
        .filter(|incident| {
            incident
                .merged_into
                .as_deref()
                .is_some_and(|target| target != incident.id && ids.contains(target))
        })
        .map(|incident| incident.id.clone())
        .collect()
}

/// The configured priority names of a major incident, normalised; none when the setting is empty.
fn major_priorities(settings: &Settings) -> Option<Vec<String>> {
    settings
        .names(MAJOR_INCIDENT_PRIORITIES.key)
        .map(|names| normalize_priority_names(&names))
        .filter(|names| !names.is_empty())
}

/// The configured priorities that no incident of the run has: a name nobody used in the window, or
/// one PagerDuty does not know.
pub fn priorities_no_incident_has(inputs: &Inputs, settings: &Settings) -> Vec<String> {
    let used: BTreeSet<String> = inputs
        .incidents
        .iter()
        .filter_map(incident_priority_label)
        .map(|label| label.to_ascii_lowercase())
        .collect();
    major_priorities(settings)
        .unwrap_or_default()
        .into_iter()
        .filter(|name| !used.contains(name))
        .collect()
}

/// Why the configured priorities cannot say which incidents are major, when they cannot: PagerDuty
/// has no priority of a configured name, or its priorities could not be read to look up a name no
/// incident has. A priority that exists and was not used is no gap.
fn priorities_gap(inputs: &Inputs, settings: &Settings) -> Option<(CoverageReason, String)> {
    let unused = priorities_no_incident_has(inputs, settings);
    if unused.is_empty() {
        return None;
    }
    if let Some(error) = inputs.priorities_error {
        return Some((
            coverage_reason(error),
            format!(
                "No incident has the priority {}, and PagerDuty's priorities could not be read to check that it exists. Reading them needs the {SCOPE_PRIORITIES} scope.",
                unused.join(", ")
            ),
        ));
    }
    let known: BTreeSet<String> = inputs
        .priority_names
        .as_ref()?
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    let unknown: Vec<String> = unused
        .into_iter()
        .filter(|name| !known.contains(name))
        .collect();
    (!unknown.is_empty()).then(|| {
        (
            CoverageReason::NotStated,
            format!(
                "PagerDuty has no priority named {}. Correct the major incident priorities in this test's settings.",
                unknown.join(", ")
            ),
        )
    })
}

/// The observation that says how many incidents of the window a test left out because one it
/// judged answers for them; none when there is no such incident. `judges` is the test's own scope.
fn merged_observation(
    inputs: &Inputs,
    window_from: Option<DateTime<Utc>>,
    judged_ids: &BTreeSet<&str>,
    judges: impl Fn(&Incident) -> bool,
) -> Option<Observation> {
    let count = dedup_incidents(&inputs.incidents)
        .into_iter()
        .filter(|incident| {
            incident.merged_into.is_some()
                && window_from.is_some_and(|from| incident.created_at >= from)
                && judges(incident)
                && !judged_ids.contains(incident.id.as_str())
        })
        .count();
    let detail = match count {
        0 => return None,
        1 => "1 more incident was merged into one of those counted above and is not judged on its own."
            .to_owned(),
        _ => format!(
            "{count} more incidents were merged into one of those counted above and are not judged on their own."
        ),
    };
    Some(Observation {
        key: "incidents-merged".to_owned(),
        label: "Merged incidents".to_owned(),
        detail,
        source: SOURCE.to_owned(),
        observed_at: inputs.observed_at,
    })
}

fn resolve_lookback_window(
    inputs: &Inputs,
    settings: &Settings,
) -> Result<(u16, DateTime<Utc>), (Coverage, String)> {
    let Some(lookback_days) = settings
        .days(INCIDENT_LOOKBACK_DAYS.key)
        .filter(|days| (MIN_INCIDENT_LOOKBACK_DAYS..=MAX_INCIDENT_LOOKBACK_DAYS).contains(days))
    else {
        return Err((
            Coverage::interrupted(false, CoverageReason::SettingNotSet),
            format!(
                "{} ({}) is not set to a valid value between {MIN_INCIDENT_LOOKBACK_DAYS} and {MAX_INCIDENT_LOOKBACK_DAYS} days.",
                INCIDENT_LOOKBACK_DAYS.label, INCIDENT_LOOKBACK_DAYS.key
            ),
        ));
    };
    let Some(span) = ChronoDuration::try_days(i64::from(lookback_days)) else {
        return Err((
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            "Configured incident_lookback_days could not be represented as a time span.".to_owned(),
        ));
    };
    let rule_window_from = inputs.observed_at - span;
    if let Some(fetched_from) = inputs.window_from
        && rule_window_from < fetched_from
    {
        return Err((
            Coverage::interrupted(!inputs.incidents.is_empty(), CoverageReason::PaginationGap),
            format!(
                "The stored incident listing starts at {}, which does not cover the configured {lookback_days}-day lookback window starting at {}.",
                fetched_from.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                rule_window_from.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            ),
        ));
    }
    let effective_from = inputs
        .window_from
        .map_or(rule_window_from, |fetched_from| {
            fetched_from.max(rule_window_from)
        })
        .min(inputs.observed_at);
    Ok((lookback_days, effective_from))
}

/// Lifecycle timestamp status of one PagerDuty incident in Rule 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutyIncidentTimingStatus)]
pub enum IncidentTimingStatus {
    Recorded,
    OpenAcknowledged,
    OpenUnacknowledged,
    MissingLifecycleTimestamps,
}

/// Evaluation detail of one PagerDuty incident in Rule 2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyIncidentTimingRow)]
pub struct IncidentTimingRow {
    pub incident_id: String,
    #[schema(required = true)]
    pub incident_number: Option<u64>,
    pub title: String,
    pub status: String,
    pub urgency: String,
    #[schema(required = true)]
    pub priority_name: Option<String>,
    #[schema(required = true)]
    pub service_name: Option<String>,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub acknowledged_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub resolved_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub time_to_acknowledge_seconds: Option<u64>,
    #[schema(required = true)]
    pub time_to_resolve_seconds: Option<u64>,
    pub timing_status: IncidentTimingStatus,
    pub reason: String,
}

/// Assessment of Rule 2 (`pagerduty-incident-acknowledgement-and-resolution`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyIncidentTimingsAssessment)]
pub struct IncidentTimingsAssessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub lookback_days: u16,
    #[schema(required = true)]
    pub window_from: Option<DateTime<Utc>>,
    pub total_incidents: u32,
    pub recorded_resolved: u32,
    pub open_acknowledged: u32,
    pub open_unacknowledged: u32,
    pub missing_lifecycle_timestamps: u32,
    #[schema(required = true)]
    pub integrity_error: Option<String>,
    pub incidents: Vec<IncidentTimingRow>,
}

/// Compact replayable verdict facts attached to Rule 2's exported [`CheckResult`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IncidentTimingsJudgedInputs {
    pub complete: bool,
    pub total_incidents: u32,
    pub recorded_resolved: u32,
    pub open_acknowledged: u32,
    pub open_unacknowledged: u32,
    pub missing_lifecycle_timestamps: u32,
}

impl IncidentTimingsJudgedInputs {
    pub fn consistent(&self) -> bool {
        if !self.complete && self.missing_lifecycle_timestamps == 0 {
            return self.total_incidents == 0
                && self.recorded_resolved == 0
                && self.open_acknowledged == 0
                && self.open_unacknowledged == 0;
        }
        self.recorded_resolved
            .checked_add(self.open_acknowledged)
            .and_then(|sum| sum.checked_add(self.open_unacknowledged))
            .and_then(|sum| sum.checked_add(self.missing_lifecycle_timestamps))
            == Some(self.total_incidents)
    }

    pub fn outcome(&self) -> ContractOutcome {
        if self.missing_lifecycle_timestamps > 0 {
            ContractOutcome::Failed
        } else if !self.complete {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_incident_timings(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(INCIDENT_TIMINGS_PARAMETERS.parameters)
    {
        return None;
    }
    let _days = judged.settings.days(INCIDENT_LOOKBACK_DAYS.key)?;
    let inputs = serde_json::from_value::<IncidentTimingsJudgedInputs>(judged.judged.clone())
        .ok()
        .filter(IncidentTimingsJudgedInputs::consistent)?;
    Some(inputs.outcome())
}

fn incomplete_incident_timings(
    coverage: Coverage,
    lookback_days: u16,
    window_from: Option<DateTime<Utc>>,
    integrity_error: Option<String>,
) -> (IncidentTimingsAssessment, IncidentTimingsJudgedInputs) {
    (
        IncidentTimingsAssessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            lookback_days,
            window_from,
            total_incidents: 0,
            recorded_resolved: 0,
            open_acknowledged: 0,
            open_unacknowledged: 0,
            missing_lifecycle_timestamps: 0,
            integrity_error,
            incidents: Vec::new(),
        },
        IncidentTimingsJudgedInputs::default(),
    )
}

/// Evaluates Rule 2 (`pagerduty-incident-acknowledgement-and-resolution`) from normalized inputs
/// and Rule 2's resolved [`Settings`].
pub fn evaluate_incident_timings(
    inputs: &Inputs,
    settings: &Settings,
) -> (IncidentTimingsAssessment, IncidentTimingsJudgedInputs) {
    let default_days = settings
        .days(INCIDENT_LOOKBACK_DAYS.key)
        .unwrap_or(DEFAULT_INCIDENT_LOOKBACK_DAYS);
    let rule_errors = [inputs.incidents_error, inputs.incident_logs_error];
    if inputs.failure.is_some() || rule_errors.iter().any(Option::is_some) {
        let observed_any = !inputs.incidents.is_empty();
        let mut coverage = Coverage::complete();
        if let Some(failure) = inputs.failure {
            coverage = coverage.and(observed_any, failure_coverage_reason(failure));
        }
        for error in rule_errors.into_iter().flatten() {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if inputs.failure.is_none()
            && (inputs.incident_logs_error.is_none() || !inputs.incident_logs_unread.is_empty())
        {
            // An incident whose log entries were not read has no times to judge.
            let mut undecided = merged_into_unread(inputs);
            undecided.extend(inputs.incident_logs_unread.iter().map(String::as_str));
            let (read, judged) = evaluate_read_incident_timings(inputs, settings, &undecided);
            if read.outcome == Outcome::Failed {
                return (
                    IncidentTimingsAssessment {
                        coverage: coverage.state(),
                        coverage_reasons: coverage.reasons().to_vec(),
                        ..read
                    },
                    IncidentTimingsJudgedInputs {
                        complete: false,
                        ..judged
                    },
                );
            }
        }
        return incomplete_incident_timings(coverage, default_days, inputs.window_from, None);
    }
    evaluate_read_incident_timings(inputs, settings, &BTreeSet::new())
}

/// The incidents merged into one that an incomplete listing left out: that other incident may
/// answer for them.
fn merged_into_unread(inputs: &Inputs) -> BTreeSet<&str> {
    if inputs.incidents_error.is_none() {
        return BTreeSet::new();
    }
    let read: BTreeSet<&str> = inputs
        .incidents
        .iter()
        .map(|incident| incident.id.as_str())
        .collect();
    inputs
        .incidents
        .iter()
        .filter(|incident| {
            incident
                .merged_into
                .as_deref()
                .is_some_and(|target| !read.contains(target))
        })
        .map(|incident| incident.id.as_str())
        .collect()
}

/// Judges the incidents in `inputs`, whose listing is taken as complete, but not the `undecided`
/// ones. Those still answer for the incidents that were merged into them.
fn evaluate_read_incident_timings(
    inputs: &Inputs,
    settings: &Settings,
    undecided: &BTreeSet<&str>,
) -> (IncidentTimingsAssessment, IncidentTimingsJudgedInputs) {
    let default_days = settings
        .days(INCIDENT_LOOKBACK_DAYS.key)
        .unwrap_or(DEFAULT_INCIDENT_LOOKBACK_DAYS);

    let (lookback_days, effective_from) = match resolve_lookback_window(inputs, settings) {
        Ok(resolved) => resolved,
        Err((coverage, reason)) => {
            return incomplete_incident_timings(
                coverage,
                default_days,
                inputs.window_from,
                Some(reason),
            );
        }
    };

    let services_by_id: BTreeMap<&str, String> = inputs
        .services
        .iter()
        .map(|service| (service.id.as_str(), service_display_name(service)))
        .collect();

    let mut in_window: Vec<&Incident> = dedup_incidents(&inputs.incidents)
        .into_iter()
        .filter(|incident| incident.created_at >= effective_from)
        .collect();
    let merged = merged_into_judged(&in_window);
    in_window.retain(|incident| {
        !merged.contains(&incident.id) && !undecided.contains(incident.id.as_str())
    });
    in_window.sort_by(|a, b| (a.created_at, a.id.as_str()).cmp(&(b.created_at, b.id.as_str())));

    let mut rows = Vec::with_capacity(in_window.len());
    let mut recorded_resolved: u32 = 0;
    let mut open_acknowledged: u32 = 0;
    let mut open_unacknowledged: u32 = 0;
    let mut missing_lifecycle_timestamps: u32 = 0;

    for incident in in_window {
        let acknowledged_at = incident
            .log_acknowledged_at
            .or_else(|| incident.acknowledgements.iter().map(|ack| ack.at).min());
        let resolved_at = incident.resolved_at.or(incident.log_resolved_at);

        let time_to_acknowledge_seconds = if let Some(ack) = acknowledged_at {
            if ack < incident.created_at {
                return incomplete_incident_timings(
                    Coverage::interrupted(true, CoverageReason::Contradictory),
                    lookback_days,
                    Some(effective_from),
                    Some(format!(
                        "Incident {} has acknowledged_at ({}) earlier than created_at ({}).",
                        incident.id,
                        format_timestamp(Some(ack)),
                        format_timestamp(Some(incident.created_at)),
                    )),
                );
            }
            let Ok(secs) = u64::try_from((ack - incident.created_at).num_seconds()) else {
                return incomplete_incident_timings(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    lookback_days,
                    Some(effective_from),
                    Some(format!(
                        "Incident {} acknowledgement duration overflowed.",
                        incident.id
                    )),
                );
            };
            Some(secs)
        } else {
            None
        };

        let time_to_resolve_seconds = if let Some(res) = resolved_at {
            if res < incident.created_at {
                return incomplete_incident_timings(
                    Coverage::interrupted(true, CoverageReason::Contradictory),
                    lookback_days,
                    Some(effective_from),
                    Some(format!(
                        "Incident {} has resolved_at ({}) earlier than created_at ({}).",
                        incident.id,
                        format_timestamp(Some(res)),
                        format_timestamp(Some(incident.created_at)),
                    )),
                );
            }
            let Ok(secs) = u64::try_from((res - incident.created_at).num_seconds()) else {
                return incomplete_incident_timings(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    lookback_days,
                    Some(effective_from),
                    Some(format!(
                        "Incident {} resolution duration overflowed.",
                        incident.id
                    )),
                );
            };
            Some(secs)
        } else {
            None
        };

        if let (Some(ack), Some(res)) = (acknowledged_at, resolved_at)
            && res < ack
        {
            return incomplete_incident_timings(
                Coverage::interrupted(true, CoverageReason::Contradictory),
                lookback_days,
                Some(effective_from),
                Some(format!(
                    "Incident {} has resolved_at ({}) earlier than acknowledged_at ({}).",
                    incident.id,
                    format_timestamp(Some(res)),
                    format_timestamp(Some(ack)),
                )),
            );
        }

        let normalized_status = incident.status.trim().to_ascii_lowercase();
        let (timing_status, reason) = match normalized_status.as_str() {
            "resolved" => match (acknowledged_at, resolved_at) {
                (Some(_), Some(_)) => {
                    let Some(next) = recorded_resolved.checked_add(1) else {
                        return incomplete_incident_timings(
                            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                            lookback_days,
                            Some(effective_from),
                            Some("Incident count overflowed.".to_owned()),
                        );
                    };
                    recorded_resolved = next;
                    (
                        IncidentTimingStatus::Recorded,
                        format!(
                            "Acknowledged in {}s and resolved in {}s.",
                            time_to_acknowledge_seconds.unwrap_or(0),
                            time_to_resolve_seconds.unwrap_or(0),
                        ),
                    )
                }
                (None, None) => {
                    let Some(next) = missing_lifecycle_timestamps.checked_add(1) else {
                        return incomplete_incident_timings(
                            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                            lookback_days,
                            Some(effective_from),
                            Some("Incident count overflowed.".to_owned()),
                        );
                    };
                    missing_lifecycle_timestamps = next;
                    (
                        IncidentTimingStatus::MissingLifecycleTimestamps,
                        "Resolved incident is missing both acknowledgement and resolution timestamps."
                            .to_owned(),
                    )
                }
                (None, Some(_)) => {
                    let Some(next) = missing_lifecycle_timestamps.checked_add(1) else {
                        return incomplete_incident_timings(
                            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                            lookback_days,
                            Some(effective_from),
                            Some("Incident count overflowed.".to_owned()),
                        );
                    };
                    missing_lifecycle_timestamps = next;
                    (
                        IncidentTimingStatus::MissingLifecycleTimestamps,
                        "Resolved incident is missing an acknowledgement timestamp.".to_owned(),
                    )
                }
                (Some(_), None) => {
                    let Some(next) = missing_lifecycle_timestamps.checked_add(1) else {
                        return incomplete_incident_timings(
                            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                            lookback_days,
                            Some(effective_from),
                            Some("Incident count overflowed.".to_owned()),
                        );
                    };
                    missing_lifecycle_timestamps = next;
                    (
                        IncidentTimingStatus::MissingLifecycleTimestamps,
                        "Resolved incident is missing a resolution timestamp.".to_owned(),
                    )
                }
            },
            "acknowledged" => match acknowledged_at {
                Some(_) => {
                    let Some(next) = open_acknowledged.checked_add(1) else {
                        return incomplete_incident_timings(
                            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                            lookback_days,
                            Some(effective_from),
                            Some("Incident count overflowed.".to_owned()),
                        );
                    };
                    open_acknowledged = next;
                    (
                        IncidentTimingStatus::OpenAcknowledged,
                        format!(
                            "Open incident acknowledged in {}s; not yet resolved.",
                            time_to_acknowledge_seconds.unwrap_or(0)
                        ),
                    )
                }
                None => {
                    let Some(next) = missing_lifecycle_timestamps.checked_add(1) else {
                        return incomplete_incident_timings(
                            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                            lookback_days,
                            Some(effective_from),
                            Some("Incident count overflowed.".to_owned()),
                        );
                    };
                    missing_lifecycle_timestamps = next;
                    (
                        IncidentTimingStatus::MissingLifecycleTimestamps,
                        "Acknowledged incident is missing an acknowledgement timestamp.".to_owned(),
                    )
                }
            },
            "triggered" => {
                let Some(next) = open_unacknowledged.checked_add(1) else {
                    return incomplete_incident_timings(
                        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                        lookback_days,
                        Some(effective_from),
                        Some("Incident count overflowed.".to_owned()),
                    );
                };
                open_unacknowledged = next;
                (
                    IncidentTimingStatus::OpenUnacknowledged,
                    "Open triggered incident awaiting acknowledgement.".to_owned(),
                )
            }
            _ => {
                return incomplete_incident_timings(
                    Coverage::interrupted(true, CoverageReason::NotStated),
                    lookback_days,
                    Some(effective_from),
                    Some(format!(
                        "Incident {} reported unrecognized status {:?}.",
                        incident.id, incident.status
                    )),
                );
            }
        };

        let service_name = incident
            .service_id
            .as_deref()
            .and_then(|id| services_by_id.get(id).cloned())
            .or_else(|| non_blank(incident.service_summary.as_deref()).map(str::to_owned))
            .or_else(|| non_blank(incident.service_id.as_deref()).map(str::to_owned));

        rows.push(IncidentTimingRow {
            incident_id: incident.id.clone(),
            incident_number: incident.incident_number,
            title: incident_display_title(incident),
            status: incident.status.clone(),
            urgency: incident.urgency.clone(),
            priority_name: incident_priority_label(incident),
            service_name,
            created_at: incident.created_at,
            acknowledged_at,
            resolved_at,
            time_to_acknowledge_seconds,
            time_to_resolve_seconds,
            timing_status,
            reason,
        });
    }

    let Some(total_incidents) = recorded_resolved
        .checked_add(open_acknowledged)
        .and_then(|sum| sum.checked_add(open_unacknowledged))
        .and_then(|sum| sum.checked_add(missing_lifecycle_timestamps))
    else {
        return incomplete_incident_timings(
            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
            lookback_days,
            Some(effective_from),
            Some("Incident count overflowed.".to_owned()),
        );
    };

    let outcome = if missing_lifecycle_timestamps > 0 {
        Outcome::Failed
    } else {
        Outcome::Passed
    };
    let complete = Coverage::complete();
    (
        IncidentTimingsAssessment {
            outcome,
            coverage: complete.state(),
            coverage_reasons: complete.reasons().to_vec(),
            lookback_days,
            window_from: Some(effective_from),
            total_incidents,
            recorded_resolved,
            open_acknowledged,
            open_unacknowledged,
            missing_lifecycle_timestamps,
            integrity_error: None,
            incidents: rows,
        },
        IncidentTimingsJudgedInputs {
            complete: true,
            total_incidents,
            recorded_resolved,
            open_acknowledged,
            open_unacknowledged,
            missing_lifecycle_timestamps,
        },
    )
}

fn incident_timings_error_detail(
    inputs: &Inputs,
    assessment: &IncidentTimingsAssessment,
) -> String {
    if let Some(integrity) = assessment.integrity_error.as_deref() {
        return format!(
            "PagerDuty incident timing data failed integrity verification: {integrity}"
        );
    }
    if let Some(failure) = inputs.failure {
        return match failure {
            Failure::SecretUnreadable => {
                "The PagerDuty credential file on the server could not be read or held no usable secret, so incidents could not be read."
                    .to_owned()
            }
            Failure::TokenRefused => {
                "PagerDuty refused the OAuth client credentials, so incidents could not be read."
                    .to_owned()
            }
            Failure::RateLimited => {
                "PagerDuty rate-limited OAuth token requests beyond the retry budget, so incidents could not be read."
                    .to_owned()
            }
            Failure::TokenUnavailable => {
                "PagerDuty's OAuth token endpoint was unavailable, so incidents could not be read."
                    .to_owned()
            }
        };
    }

    let failed: Vec<(&str, SourceError)> = [
        ("incidents", inputs.incidents_error),
        ("incident log entries", inputs.incident_logs_error),
    ]
    .into_iter()
    .filter_map(|(name, err)| err.map(|error| (name, error)))
    .collect();

    if failed.is_empty() {
        return "PagerDuty incident listings were incomplete.".to_owned();
    }

    let parts: Vec<String> = failed
        .into_iter()
        .map(|(name, error)| match error {
            SourceError::Authentication => {
                format!("{name}: credentials were refused by PagerDuty")
            }
            SourceError::ScopeDenied => format!("{name}: incidents.read scope was not granted"),
            SourceError::PlanNotIncluded => format!("{name}: not included on this PagerDuty plan"),
            SourceError::RateLimited => format!("{name}: rate-limited beyond the retry budget"),
            SourceError::PaginationGap => format!(
                "{name}: listing did not complete (pagination gap or 10,000-record ceiling)"
            ),
            SourceError::Unavailable => {
                format!("{name}: PagerDuty API was unavailable or the run deadline expired")
            }
            SourceError::InvalidResponse => {
                format!("{name}: PagerDuty returned an unreadable response")
            }
            SourceError::ResponseTooLarge => format!(
                "{name}: {}",
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ),
        })
        .collect();
    format!(
        "Could not complete PagerDuty incident timing reads: {}.",
        parts.join("; ")
    )
}

fn incident_timing_observation(row: &IncidentTimingRow, observed_at: DateTime<Utc>) -> Observation {
    let status_label = match row.timing_status {
        IncidentTimingStatus::Recorded => "recorded",
        IncidentTimingStatus::OpenAcknowledged => "open (acknowledged)",
        IncidentTimingStatus::OpenUnacknowledged => "open (triggered)",
        IncidentTimingStatus::MissingLifecycleTimestamps => "missing lifecycle timestamps",
    };
    let number_prefix = row
        .incident_number
        .map_or_else(String::new, |num| format!("#{num} "));
    Observation {
        key: format!("incident-{}", row.incident_id),
        label: format!("Incident {number_prefix}{}", row.title),
        detail: format!(
            "Status {}; timing {status_label}; urgency {}; priority {}; service {}; created {}; acknowledged {}; resolved {}. {}",
            row.status,
            row.urgency,
            row.priority_name.as_deref().unwrap_or("none"),
            row.service_name.as_deref().unwrap_or("unknown"),
            format_timestamp(Some(row.created_at)),
            format_timestamp(row.acknowledged_at),
            format_timestamp(row.resolved_at),
            row.reason,
        ),
        source: format!("{SOURCE}, incident {}", row.incident_id),
        observed_at,
    }
}

/// Builds the portable [`CheckResult`] for Rule 2 (`pagerduty-incident-acknowledgement-and-resolution`),
/// attaching compact `.with_judged(...)` and `.with_settings(...)` on every run and binary-searching
/// per-incident observations to stay within `portable::MAX_BYTES` (64 KiB).
#[allow(clippy::too_many_arguments)]
pub fn incident_timings_result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &IncidentTimingsAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let (_, judged_inputs) = evaluate_incident_timings(inputs, settings);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();

    let resources = failing_resources(
        assessment.outcome,
        assessment.coverage,
        "incident",
        assessment
            .incidents
            .iter()
            .filter(|row| row.timing_status == IncidentTimingStatus::MissingLifecycleTimestamps)
            .map(|row| (row.incident_id.as_str(), row.title.as_str())),
    );

    let undecided = !judged_inputs.complete && assessment.outcome != Outcome::Failed;
    let summary_detail = if undecided {
        incident_timings_error_detail(inputs, assessment)
    } else if assessment.total_incidents == 0 {
        format!(
            "0 incidents occurred in the observed {}-day window.",
            assessment.lookback_days
        )
    } else {
        format!(
            "{} incidents observed in the {}-day window: {} resolved with recorded acknowledgement and resolution timestamps, {} open acknowledged, {} open triggered, {} missing lifecycle timestamps.",
            assessment.total_incidents,
            assessment.lookback_days,
            assessment.recorded_resolved,
            assessment.open_acknowledged,
            assessment.open_unacknowledged,
            assessment.missing_lifecycle_timestamps,
        )
    };

    let mut facts = vec![Observation {
        key: "incidents".to_owned(),
        label: "PagerDuty incidents".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if judged_inputs.complete {
        let judged_ids: BTreeSet<&str> = assessment
            .incidents
            .iter()
            .map(|row| row.incident_id.as_str())
            .collect();
        facts.extend(merged_observation(
            inputs,
            assessment.window_from,
            &judged_ids,
            |_| true,
        ));
    }

    if !judged_inputs.complete {
        if !undecided {
            facts.push(incomplete_reading_observation(
                incident_timings_error_detail(inputs, assessment),
                finished_at,
            ));
        }
        let missing_scopes: BTreeSet<&str> = inputs
            .missing_scopes
            .iter()
            .map(String::as_str)
            .filter(|scope| *scope == SCOPE_INCIDENTS)
            .collect();
        for scope in missing_scopes {
            facts.push(Observation {
                key: format!("scope-{scope}"),
                label: "Scope not granted".to_owned(),
                detail: format!("PagerDuty refused the listing that requires the {scope} scope."),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
    }

    let mut listed: Vec<&IncidentTimingRow> = assessment.incidents.iter().collect();
    listed.sort_by_key(|row| match row.timing_status {
        IncidentTimingStatus::MissingLifecycleTimestamps => 0,
        IncidentTimingStatus::OpenUnacknowledged => 1,
        IncidentTimingStatus::OpenAcknowledged => 2,
        IncidentTimingStatus::Recorded => 3,
    });

    let description = if undecided {
        "PagerDuty incident acknowledgement and resolution times could not be judged because incident reads were incomplete or failed integrity verification."
            .to_owned()
    } else if assessment.total_incidents == 0 {
        format!(
            "0 incidents occurred in the observed {}-day PagerDuty lookback window.",
            assessment.lookback_days
        )
    } else {
        format!(
            "PagerDuty acknowledgement and resolution timestamps across {} incidents in the {}-day window.",
            assessment.total_incidents, assessment.lookback_days
        )
    };

    let window_from = assessment
        .window_from
        .or(inputs.window_from)
        .map(|from| from.min(finished_at));

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|row| incident_timing_observation(row, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "incidents-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more incidents are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: INCIDENT_TIMINGS,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec![
                        "incidents".to_owned(),
                        "incident_log_entries".to_owned(),
                    ],
                    window_from,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_failing_resources(resources.clone())
        .with_judged(judged.clone())
        .with_settings(settings.clone())
    };

    let whole = keeping(listed.len());
    if listed.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, listed.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    portable::without_unfit_resources(workspace, keeping(fitting))
}

/// Review and follow-up compliance status of one resolved major PagerDuty incident in Rule 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutyReviewCheckStatus)]
pub enum ReviewCheckStatus {
    Completed,
    MissingReview,
    ReviewIncomplete,
    FollowUpsIncomplete,
}

/// Evaluation detail of one resolved major PagerDuty incident in Rule 3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyPostIncidentReviewRow)]
pub struct PostIncidentReviewRow {
    pub incident_id: String,
    #[schema(required = true)]
    pub incident_number: Option<u64>,
    pub title: String,
    pub urgency: String,
    #[schema(required = true)]
    pub priority_name: Option<String>,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub resolved_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub review_id: Option<String>,
    #[schema(required = true)]
    pub review_status: Option<String>,
    #[schema(required = true)]
    pub review_completed_at: Option<DateTime<Utc>>,
    pub action_items_completed: u32,
    pub action_items_total: u32,
    pub status: ReviewCheckStatus,
    pub reason: String,
}

/// Assessment of Rule 3 (`pagerduty-post-incident-reviews-completed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyPostIncidentReviewsAssessment)]
pub struct PostIncidentReviewsAssessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub lookback_days: u16,
    #[schema(required = true)]
    pub window_from: Option<DateTime<Utc>>,
    /// True when Post-Incident Reviews are gated by the PagerDuty account's plan tier.
    pub plan_gated: bool,
    pub major_incidents: u32,
    pub completed_reviews: u32,
    pub missing_reviews: u32,
    pub incomplete_reviews: u32,
    pub incomplete_follow_ups: u32,
    #[schema(required = true)]
    pub integrity_error: Option<String>,
    pub incidents: Vec<PostIncidentReviewRow>,
}

/// Compact replayable verdict facts attached to Rule 3's exported [`CheckResult`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PostIncidentReviewsJudgedInputs {
    pub complete: bool,
    pub major_incidents: u32,
    pub completed_reviews: u32,
    pub missing_reviews: u32,
    pub incomplete_reviews: u32,
    pub incomplete_follow_ups: u32,
}

impl PostIncidentReviewsJudgedInputs {
    fn any_failing(&self) -> bool {
        self.missing_reviews > 0 || self.incomplete_reviews > 0 || self.incomplete_follow_ups > 0
    }

    pub fn consistent(&self) -> bool {
        if !self.complete && !self.any_failing() {
            return self.major_incidents == 0 && self.completed_reviews == 0;
        }
        self.completed_reviews
            .checked_add(self.missing_reviews)
            .and_then(|sum| sum.checked_add(self.incomplete_reviews))
            .and_then(|sum| sum.checked_add(self.incomplete_follow_ups))
            == Some(self.major_incidents)
    }

    pub fn outcome(&self) -> ContractOutcome {
        if self.any_failing() {
            ContractOutcome::Failed
        } else if !self.complete {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_post_incident_reviews(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(POST_INCIDENT_REVIEWS_PARAMETERS.parameters)
    {
        return None;
    }
    let _days = judged.settings.days(INCIDENT_LOOKBACK_DAYS.key)?;
    let inputs = serde_json::from_value::<PostIncidentReviewsJudgedInputs>(judged.judged.clone())
        .ok()
        .filter(PostIncidentReviewsJudgedInputs::consistent)?;
    Some(inputs.outcome())
}

fn incomplete_post_incident_reviews(
    coverage: Coverage,
    lookback_days: u16,
    window_from: Option<DateTime<Utc>>,
    plan_gated: bool,
    integrity_error: Option<String>,
) -> (
    PostIncidentReviewsAssessment,
    PostIncidentReviewsJudgedInputs,
) {
    (
        PostIncidentReviewsAssessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            lookback_days,
            window_from,
            plan_gated,
            major_incidents: 0,
            completed_reviews: 0,
            missing_reviews: 0,
            incomplete_reviews: 0,
            incomplete_follow_ups: 0,
            integrity_error,
            incidents: Vec::new(),
        },
        PostIncidentReviewsJudgedInputs::default(),
    )
}

/// Evaluates Rule 3 (`pagerduty-post-incident-reviews-completed`) from normalized inputs and
/// Rule 3's resolved [`Settings`].
pub fn evaluate_post_incident_reviews(
    inputs: &Inputs,
    settings: &Settings,
) -> (
    PostIncidentReviewsAssessment,
    PostIncidentReviewsJudgedInputs,
) {
    let default_days = settings
        .days(INCIDENT_LOOKBACK_DAYS.key)
        .unwrap_or(DEFAULT_INCIDENT_LOOKBACK_DAYS);
    let plan_gated = inputs.reviews_error == Some(SourceError::PlanNotIncluded)
        || inputs.action_items_error == Some(SourceError::PlanNotIncluded);
    let rule_errors = [
        inputs.incidents_error,
        inputs.reviews_error,
        inputs.action_items_error,
    ];
    if inputs.failure.is_some() || rule_errors.iter().any(Option::is_some) {
        let observed_any = !inputs.incidents.is_empty()
            || !inputs.incident_reviews.is_empty()
            || !inputs.action_items.is_empty();
        let mut coverage = Coverage::complete();
        if let Some(failure) = inputs.failure {
            coverage = coverage.and(observed_any, failure_coverage_reason(failure));
        }
        for error in rule_errors.into_iter().flatten() {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if inputs.failure.is_none() && !plan_gated {
            let mut undecided = merged_into_unread(inputs);
            if inputs.reviews_error.is_some() {
                // The review of an incident may be among those not read.
                let reviewed: BTreeSet<&str> = inputs
                    .incident_reviews
                    .iter()
                    .map(|review| review.incident_id.trim())
                    .collect();
                undecided.extend(
                    inputs
                        .incidents
                        .iter()
                        .map(|incident| incident.id.as_str())
                        .filter(|id| !reviewed.contains(id)),
                );
            }
            let (read, judged) = evaluate_read_post_incident_reviews(inputs, settings, &undecided);
            if read.outcome == Outcome::Failed {
                return (
                    PostIncidentReviewsAssessment {
                        coverage: coverage.state(),
                        coverage_reasons: coverage.reasons().to_vec(),
                        ..read
                    },
                    PostIncidentReviewsJudgedInputs {
                        complete: false,
                        ..judged
                    },
                );
            }
        }
        return incomplete_post_incident_reviews(
            coverage,
            default_days,
            inputs.window_from,
            plan_gated,
            None,
        );
    }
    evaluate_read_post_incident_reviews(inputs, settings, &BTreeSet::new())
}

/// Judges the incidents and reviews in `inputs`, whose listings are taken as complete, but not the
/// `undecided` incidents. Those still answer for the incidents that were merged into them.
fn evaluate_read_post_incident_reviews(
    inputs: &Inputs,
    settings: &Settings,
    undecided: &BTreeSet<&str>,
) -> (
    PostIncidentReviewsAssessment,
    PostIncidentReviewsJudgedInputs,
) {
    let default_days = settings
        .days(INCIDENT_LOOKBACK_DAYS.key)
        .unwrap_or(DEFAULT_INCIDENT_LOOKBACK_DAYS);

    let (lookback_days, effective_from) = match resolve_lookback_window(inputs, settings) {
        Ok(resolved) => resolved,
        Err((coverage, reason)) => {
            return incomplete_post_incident_reviews(
                coverage,
                default_days,
                inputs.window_from,
                false,
                Some(reason),
            );
        }
    };

    let mut reviews_by_incident: BTreeMap<&str, &IncidentReview> = BTreeMap::new();
    for review in &inputs.incident_reviews {
        let iid = review.incident_id.trim();
        if iid.is_empty() {
            return incomplete_post_incident_reviews(
                Coverage::interrupted(true, CoverageReason::NotStated),
                lookback_days,
                Some(effective_from),
                false,
                Some(format!(
                    "Post-incident review {} did not specify an incident_id.",
                    review.id
                )),
            );
        }
        if let Some(existing) = reviews_by_incident.insert(iid, review)
            && (existing.id != review.id || existing != review)
        {
            return incomplete_post_incident_reviews(
                Coverage::interrupted(true, CoverageReason::Contradictory),
                lookback_days,
                Some(effective_from),
                false,
                Some(format!(
                    "Multiple conflicting post-incident reviews ({} and {}) were returned for incident {iid}.",
                    existing.id, review.id
                )),
            );
        }
    }

    let mut action_items_by_incident: BTreeMap<&str, Vec<&ActionItem>> = BTreeMap::new();
    for item in &inputs.action_items {
        let iid = item.incident_id.trim();
        if !iid.is_empty() {
            action_items_by_incident.entry(iid).or_default().push(item);
        }
    }

    let major_priorities = major_priorities(settings);
    let major_priority_set: Option<BTreeSet<&str>> = major_priorities
        .as_ref()
        .map(|names| names.iter().map(String::as_str).collect());

    let mut major_resolved: Vec<&Incident> = dedup_incidents(&inputs.incidents)
        .into_iter()
        .filter(|incident| {
            incident.created_at >= effective_from
                && incident.status.trim().eq_ignore_ascii_case("resolved")
                && is_major_incident(incident, major_priority_set.as_ref())
        })
        .collect();
    let merged = merged_into_judged(&major_resolved);
    major_resolved.retain(|incident| {
        !merged.contains(&incident.id) && !undecided.contains(incident.id.as_str())
    });
    major_resolved
        .sort_by(|a, b| (a.created_at, a.id.as_str()).cmp(&(b.created_at, b.id.as_str())));

    let mut rows = Vec::with_capacity(major_resolved.len());
    let mut completed_reviews: u32 = 0;
    let mut missing_reviews: u32 = 0;
    let mut incomplete_reviews: u32 = 0;
    let mut incomplete_follow_ups: u32 = 0;

    for incident in major_resolved {
        let resolved_at = incident.resolved_at.or(incident.log_resolved_at);
        let Some(review) = reviews_by_incident.get(incident.id.as_str()).copied() else {
            let Some(next) = missing_reviews.checked_add(1) else {
                return incomplete_post_incident_reviews(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    lookback_days,
                    Some(effective_from),
                    false,
                    Some("Major incident count overflowed.".to_owned()),
                );
            };
            missing_reviews = next;
            rows.push(PostIncidentReviewRow {
                incident_id: incident.id.clone(),
                incident_number: incident.incident_number,
                title: incident_display_title(incident),
                urgency: incident.urgency.clone(),
                priority_name: incident_priority_label(incident),
                created_at: incident.created_at,
                resolved_at,
                review_id: None,
                review_status: None,
                review_completed_at: None,
                action_items_completed: 0,
                action_items_total: 0,
                status: ReviewCheckStatus::MissingReview,
                reason: "Resolved major incident has no post-incident review.".to_owned(),
            });
            continue;
        };

        let review_status_norm = review.status.trim().to_ascii_lowercase();
        if !matches!(
            review_status_norm.as_str(),
            "started" | "in_review" | "completed"
        ) {
            return incomplete_post_incident_reviews(
                Coverage::interrupted(true, CoverageReason::NotStated),
                lookback_days,
                Some(effective_from),
                false,
                Some(format!(
                    "Post-incident review {} for incident {} reported unrecognized status {:?}.",
                    review.id, incident.id, review.status
                )),
            );
        }

        if review.completed_action_item_count > review.action_item_count {
            return incomplete_post_incident_reviews(
                Coverage::interrupted(true, CoverageReason::Contradictory),
                lookback_days,
                Some(effective_from),
                false,
                Some(format!(
                    "Post-incident review {} for incident {} reported completed_action_item_count ({}) greater than action_item_count ({}).",
                    review.id,
                    incident.id,
                    review.completed_action_item_count,
                    review.action_item_count,
                )),
            );
        }

        let listed_items = action_items_by_incident
            .get(incident.id.as_str())
            .map_or(&[][..], Vec::as_slice);
        let Ok(listed_total) = u32::try_from(listed_items.len()) else {
            return incomplete_post_incident_reviews(
                Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                lookback_days,
                Some(effective_from),
                false,
                Some("Action item count overflowed.".to_owned()),
            );
        };
        let mut listed_incomplete: u32 = 0;
        for item in listed_items {
            let is_incomplete = item.completed_at.is_none()
                || item.status.trim().eq_ignore_ascii_case("incomplete");
            if is_incomplete {
                let Some(next) = listed_incomplete.checked_add(1) else {
                    return incomplete_post_incident_reviews(
                        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                        lookback_days,
                        Some(effective_from),
                        false,
                        Some("Incomplete action item count overflowed.".to_owned()),
                    );
                };
                listed_incomplete = next;
            }
        }

        let reported_incomplete = review.action_item_count - review.completed_action_item_count;
        let action_items_total = review.action_item_count.max(listed_total);
        let incomplete_count = reported_incomplete.max(listed_incomplete);
        let action_items_completed = action_items_total.saturating_sub(incomplete_count);

        let (status, reason) = if review_status_norm != "completed" || review.completed_at.is_none()
        {
            let Some(next) = incomplete_reviews.checked_add(1) else {
                return incomplete_post_incident_reviews(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    lookback_days,
                    Some(effective_from),
                    false,
                    Some("Incomplete review count overflowed.".to_owned()),
                );
            };
            incomplete_reviews = next;
            let detail = if review_status_norm != "completed" {
                format!(
                    "Post-incident review {} is in status '{}' rather than 'completed'.",
                    review.id, review.status
                )
            } else {
                format!(
                    "Post-incident review {} has status 'completed' but is missing completed_at.",
                    review.id
                )
            };
            (ReviewCheckStatus::ReviewIncomplete, detail)
        } else if incomplete_count > 0 {
            let Some(next) = incomplete_follow_ups.checked_add(1) else {
                return incomplete_post_incident_reviews(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    lookback_days,
                    Some(effective_from),
                    false,
                    Some("Incomplete follow-up count overflowed.".to_owned()),
                );
            };
            incomplete_follow_ups = next;
            (
                ReviewCheckStatus::FollowUpsIncomplete,
                format!(
                    "Post-incident review {} is completed, but {incomplete_count} of {action_items_total} follow-up action items remain incomplete.",
                    review.id
                ),
            )
        } else {
            let Some(next) = completed_reviews.checked_add(1) else {
                return incomplete_post_incident_reviews(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    lookback_days,
                    Some(effective_from),
                    false,
                    Some("Completed review count overflowed.".to_owned()),
                );
            };
            completed_reviews = next;
            (
                ReviewCheckStatus::Completed,
                format!(
                    "Post-incident review {} completed with {action_items_completed}/{action_items_total} follow-up action items closed.",
                    review.id
                ),
            )
        };

        rows.push(PostIncidentReviewRow {
            incident_id: incident.id.clone(),
            incident_number: incident.incident_number,
            title: incident_display_title(incident),
            urgency: incident.urgency.clone(),
            priority_name: incident_priority_label(incident),
            created_at: incident.created_at,
            resolved_at,
            review_id: Some(review.id.clone()),
            review_status: Some(review.status.clone()),
            review_completed_at: review.completed_at,
            action_items_completed,
            action_items_total,
            status,
            reason,
        });
    }

    let Some(major_incidents) = completed_reviews
        .checked_add(missing_reviews)
        .and_then(|sum| sum.checked_add(incomplete_reviews))
        .and_then(|sum| sum.checked_add(incomplete_follow_ups))
    else {
        return incomplete_post_incident_reviews(
            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
            lookback_days,
            Some(effective_from),
            false,
            Some("Major incident count overflowed.".to_owned()),
        );
    };

    let outcome = if missing_reviews > 0 || incomplete_reviews > 0 || incomplete_follow_ups > 0 {
        Outcome::Failed
    } else {
        Outcome::Passed
    };
    let coverage = match priorities_gap(inputs, settings) {
        None => Coverage::complete(),
        Some((reason, _)) => Coverage::interrupted(true, reason),
    };
    let complete = coverage == Coverage::complete();
    if outcome == Outcome::Passed && !complete {
        return incomplete_post_incident_reviews(
            coverage,
            lookback_days,
            Some(effective_from),
            false,
            None,
        );
    }
    (
        PostIncidentReviewsAssessment {
            outcome,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            lookback_days,
            window_from: Some(effective_from),
            plan_gated: false,
            major_incidents,
            completed_reviews,
            missing_reviews,
            incomplete_reviews,
            incomplete_follow_ups,
            integrity_error: None,
            incidents: rows,
        },
        PostIncidentReviewsJudgedInputs {
            complete,
            major_incidents,
            completed_reviews,
            missing_reviews,
            incomplete_reviews,
            incomplete_follow_ups,
        },
    )
}

fn post_incident_reviews_error_detail(
    inputs: &Inputs,
    assessment: &PostIncidentReviewsAssessment,
    priorities_gap: Option<&str>,
) -> String {
    if let Some(integrity) = assessment.integrity_error.as_deref() {
        return format!(
            "PagerDuty post-incident review data failed integrity verification: {integrity}"
        );
    }
    if assessment.plan_gated && inputs.failure.is_none() && inputs.incidents_error.is_none() {
        return "Post-incident reviews are not on this PagerDuty plan.".to_owned();
    }
    if let Some(failure) = inputs.failure {
        return match failure {
            Failure::SecretUnreadable => {
                "The PagerDuty credential file on the server could not be read or held no usable secret, so post-incident reviews could not be read."
                    .to_owned()
            }
            Failure::TokenRefused => {
                "PagerDuty refused the OAuth client credentials, so post-incident reviews could not be read."
                    .to_owned()
            }
            Failure::RateLimited => {
                "PagerDuty rate-limited OAuth token requests beyond the retry budget, so post-incident reviews could not be read."
                    .to_owned()
            }
            Failure::TokenUnavailable => {
                "PagerDuty's OAuth token endpoint was unavailable, so post-incident reviews could not be read."
                    .to_owned()
            }
        };
    }

    let failed: Vec<(&str, SourceError)> = [
        ("incidents", inputs.incidents_error),
        ("post-incident reviews", inputs.reviews_error),
        ("review action items", inputs.action_items_error),
    ]
    .into_iter()
    .filter_map(|(name, err)| err.map(|error| (name, error)))
    .collect();

    if failed.is_empty() {
        return priorities_gap
            .unwrap_or("PagerDuty post-incident review listings were incomplete.")
            .to_owned();
    }

    let parts: Vec<String> = failed
        .into_iter()
        .map(|(name, error)| match error {
            SourceError::Authentication => {
                format!("{name}: credentials were refused by PagerDuty")
            }
            SourceError::ScopeDenied => format!("{name}: required read scope was not granted"),
            SourceError::PlanNotIncluded => {
                format!("{name}: Post-incident reviews are not on this PagerDuty plan.")
            }
            SourceError::RateLimited => format!("{name}: rate-limited beyond the retry budget"),
            SourceError::PaginationGap => {
                format!("{name}: listing did not complete (pagination gap)")
            }
            SourceError::Unavailable => format!("{name}: PagerDuty API was unavailable"),
            SourceError::InvalidResponse => {
                format!("{name}: PagerDuty returned an unreadable response")
            }
            SourceError::ResponseTooLarge => format!(
                "{name}: {}",
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ),
        })
        .collect();
    if assessment.plan_gated {
        format!(
            "Post-incident reviews are not on this PagerDuty plan. Additional listing issues: {}.",
            parts.join("; ")
        )
    } else {
        format!(
            "Could not complete PagerDuty post-incident review reads: {}.",
            parts.join("; ")
        )
    }
}

fn post_incident_review_observation(
    row: &PostIncidentReviewRow,
    observed_at: DateTime<Utc>,
) -> Observation {
    let status_label = match row.status {
        ReviewCheckStatus::Completed => "completed",
        ReviewCheckStatus::MissingReview => "missing review",
        ReviewCheckStatus::ReviewIncomplete => "review incomplete",
        ReviewCheckStatus::FollowUpsIncomplete => "follow-ups incomplete",
    };
    let number_prefix = row
        .incident_number
        .map_or_else(String::new, |num| format!("#{num} "));
    Observation {
        key: format!("review-incident-{}", row.incident_id),
        label: format!("Major incident {number_prefix}{}", row.title),
        detail: format!(
            "Review check {status_label}; urgency {}; priority {}; review {}; review status {}; follow-ups {}/{}. {}",
            row.urgency,
            row.priority_name.as_deref().unwrap_or("none"),
            row.review_id.as_deref().unwrap_or("none"),
            row.review_status.as_deref().unwrap_or("none"),
            row.action_items_completed,
            row.action_items_total,
            row.reason,
        ),
        source: format!("{SOURCE}, incident {}", row.incident_id),
        observed_at,
    }
}

/// Builds the portable [`CheckResult`] for Rule 3 (`pagerduty-post-incident-reviews-completed`),
/// attaching compact `.with_judged(...)` and `.with_settings(...)` on every run and binary-searching
/// per-incident observations to stay within `portable::MAX_BYTES` (64 KiB).
#[allow(clippy::too_many_arguments)]
pub fn post_incident_reviews_result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &PostIncidentReviewsAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let (_, judged_inputs) = evaluate_post_incident_reviews(inputs, settings);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let priorities_gap = (!judged_inputs.complete
        && assessment.integrity_error.is_none()
        && inputs.failure.is_none()
        && [
            inputs.incidents_error,
            inputs.reviews_error,
            inputs.action_items_error,
        ]
        .iter()
        .all(Option::is_none))
    .then(|| priorities_gap(inputs, settings))
    .flatten()
    .map(|(_, detail)| detail);

    let resources = failing_resources(
        assessment.outcome,
        assessment.coverage,
        "incident",
        assessment
            .incidents
            .iter()
            .filter(|row| row.status != ReviewCheckStatus::Completed)
            .map(|row| (row.incident_id.as_str(), row.title.as_str())),
    );

    let undecided = !judged_inputs.complete && assessment.outcome != Outcome::Failed;
    let summary_detail = if undecided {
        post_incident_reviews_error_detail(inputs, assessment, priorities_gap.as_deref())
    } else if assessment.major_incidents == 0 {
        format!(
            "0 resolved major incidents occurred in the observed {}-day window.",
            assessment.lookback_days
        )
    } else {
        format!(
            "{} of {} resolved major incidents in the {}-day window have completed post-incident reviews and closed follow-ups; {} missing review, {} review incomplete, {} follow-ups incomplete.",
            assessment.completed_reviews,
            assessment.major_incidents,
            assessment.lookback_days,
            assessment.missing_reviews,
            assessment.incomplete_reviews,
            assessment.incomplete_follow_ups,
        )
    };

    let mut facts = vec![Observation {
        key: "post-incident-reviews".to_owned(),
        label: "PagerDuty post-incident reviews".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if judged_inputs.complete {
        let judged_ids: BTreeSet<&str> = assessment
            .incidents
            .iter()
            .map(|row| row.incident_id.as_str())
            .collect();
        let priorities = major_priorities(settings);
        let priorities = priorities
            .as_ref()
            .map(|names| names.iter().map(String::as_str).collect());
        facts.extend(merged_observation(
            inputs,
            assessment.window_from,
            &judged_ids,
            |incident| {
                incident.status.trim().eq_ignore_ascii_case("resolved")
                    && is_major_incident(incident, priorities.as_ref())
            },
        ));
    }

    if !judged_inputs.complete {
        if !undecided {
            facts.push(incomplete_reading_observation(
                post_incident_reviews_error_detail(inputs, assessment, priorities_gap.as_deref()),
                finished_at,
            ));
        }
        let missing_scopes: BTreeSet<&str> = inputs
            .missing_scopes
            .iter()
            .map(String::as_str)
            .filter(|scope| POST_INCIDENT_REVIEWS_SCOPES.contains(scope))
            .collect();
        for scope in missing_scopes {
            facts.push(Observation {
                key: format!("scope-{scope}"),
                label: "Scope not granted".to_owned(),
                detail: format!("PagerDuty refused the listing that requires the {scope} scope."),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
    }

    let mut listed: Vec<&PostIncidentReviewRow> = assessment.incidents.iter().collect();
    listed.sort_by_key(|row| match row.status {
        ReviewCheckStatus::MissingReview => 0,
        ReviewCheckStatus::ReviewIncomplete => 1,
        ReviewCheckStatus::FollowUpsIncomplete => 2,
        ReviewCheckStatus::Completed => 3,
    });

    let description = if undecided {
        if assessment.plan_gated {
            "Post-incident reviews are not on this PagerDuty plan.".to_owned()
        } else if priorities_gap.is_some() {
            "PagerDuty post-incident reviews could not be judged, because a configured major incident priority could not be found."
                .to_owned()
        } else {
            "PagerDuty post-incident reviews could not be judged because one or more listings were incomplete or failed integrity verification."
                .to_owned()
        }
    } else if assessment.major_incidents == 0 {
        format!(
            "0 resolved major incidents occurred in the observed {}-day PagerDuty lookback window.",
            assessment.lookback_days
        )
    } else {
        format!(
            "PagerDuty post-incident reviews across {} resolved major incidents in the {}-day window.",
            assessment.major_incidents, assessment.lookback_days
        )
    };

    let window_from = assessment
        .window_from
        .or(inputs.window_from)
        .map(|from| from.min(finished_at));

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|row| post_incident_review_observation(row, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "reviews-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more resolved major incidents are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: POST_INCIDENT_REVIEWS,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec![
                        "incidents".to_owned(),
                        "incident_reviews".to_owned(),
                        "incident_review_action_items".to_owned(),
                    ],
                    window_from,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_failing_resources(resources.clone())
        .with_judged(judged.clone())
        .with_settings(settings.clone())
    };

    let whole = keeping(listed.len());
    if listed.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, listed.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    portable::without_unfit_resources(workspace, keeping(fitting))
}

/// Assessment of Rule 4 (`pagerduty-audit-trail-available`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyAuditTrailAssessment)]
pub struct AuditTrailAssessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// True when the PagerDuty Audit Records API is gated by the account's plan tier.
    pub plan_gated: bool,
    pub record_count: u32,
    #[schema(required = true)]
    pub latest_execution_time: Option<DateTime<Utc>>,
    pub summary: String,
}

/// Compact replayable verdict facts attached to Rule 4's exported [`CheckResult`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditTrailJudgedInputs {
    pub complete: bool,
    pub record_count: u32,
}

impl AuditTrailJudgedInputs {
    pub fn consistent(&self) -> bool {
        self.complete || self.record_count == 0
    }

    pub fn outcome(&self) -> ContractOutcome {
        if self.complete {
            ContractOutcome::Passed
        } else {
            ContractOutcome::InsufficientEvidence
        }
    }
}

fn judge_audit_trail(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.all().is_empty() {
        return None;
    }
    let inputs = serde_json::from_value::<AuditTrailJudgedInputs>(judged.judged.clone())
        .ok()
        .filter(AuditTrailJudgedInputs::consistent)?;
    Some(inputs.outcome())
}

fn audit_trail_error_summary(inputs: &Inputs) -> String {
    if inputs.audit_records_error == Some(SourceError::PlanNotIncluded) {
        return "Audit trail is not on this PagerDuty plan.".to_owned();
    }
    if let Some(failure) = inputs.failure {
        return match failure {
            Failure::SecretUnreadable => {
                "The PagerDuty credential file on the server could not be read or held no usable secret, so the audit trail could not be checked."
                    .to_owned()
            }
            Failure::TokenRefused => {
                "PagerDuty refused the OAuth client credentials, so the audit trail could not be checked."
                    .to_owned()
            }
            Failure::RateLimited => {
                "PagerDuty rate-limited OAuth token requests beyond the retry budget, so the audit trail could not be checked."
                    .to_owned()
            }
            Failure::TokenUnavailable => {
                "PagerDuty's OAuth token endpoint was unavailable, so the audit trail could not be checked."
                    .to_owned()
            }
        };
    }
    match inputs.audit_records_error {
        Some(SourceError::Authentication) => {
            "PagerDuty refused credentials when reading GET /audit/records.".to_owned()
        }
        Some(SourceError::ScopeDenied) => {
            "PagerDuty refused GET /audit/records because the optional audit_records.read scope was not granted."
                .to_owned()
        }
        Some(SourceError::PlanNotIncluded) => {
            "Audit trail is not on this PagerDuty plan.".to_owned()
        }
        Some(SourceError::RateLimited) => {
            "PagerDuty rate-limited GET /audit/records beyond the retry budget.".to_owned()
        }
        Some(SourceError::PaginationGap) => {
            "The PagerDuty GET /audit/records cursor listing did not complete.".to_owned()
        }
        Some(SourceError::Unavailable) => {
            "PagerDuty GET /audit/records was unavailable.".to_owned()
        }
        Some(SourceError::InvalidResponse) => {
            "PagerDuty returned an unreadable GET /audit/records response.".to_owned()
        }
        Some(SourceError::ResponseTooLarge) => format!(
            "PagerDuty returned a GET /audit/records response, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
        None => "PagerDuty audit trail could not be verified.".to_owned(),
    }
}

/// Evaluates Rule 4 (`pagerduty-audit-trail-available`) from normalized run inputs.
pub fn evaluate_audit_trail(inputs: &Inputs) -> (AuditTrailAssessment, AuditTrailJudgedInputs) {
    let plan_gated = inputs.audit_records_error == Some(SourceError::PlanNotIncluded);
    if inputs.failure.is_some() || inputs.audit_records_error.is_some() {
        let observed_any = !inputs.audit_records.is_empty();
        let mut coverage = Coverage::complete();
        if let Some(failure) = inputs.failure {
            coverage = coverage.and(observed_any, failure_coverage_reason(failure));
        }
        if let Some(error) = inputs.audit_records_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        return (
            AuditTrailAssessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                plan_gated,
                record_count: 0,
                latest_execution_time: None,
                summary: audit_trail_error_summary(inputs),
            },
            AuditTrailJudgedInputs {
                complete: false,
                record_count: 0,
            },
        );
    }

    let Ok(record_count) = u32::try_from(inputs.audit_records.len()) else {
        let coverage = Coverage::interrupted(true, CoverageReason::SourceUnavailable);
        return (
            AuditTrailAssessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                plan_gated: false,
                record_count: 0,
                latest_execution_time: None,
                summary: "Audit record count overflowed.".to_owned(),
            },
            AuditTrailJudgedInputs {
                complete: false,
                record_count: 0,
            },
        );
    };
    let latest_execution_time = inputs
        .audit_records
        .iter()
        .map(|record| record.execution_time)
        .max();
    let summary = match latest_execution_time {
        Some(latest) => format!(
            "PagerDuty Audit Records API is enabled and readable ({record_count} audit records observed in the default 24-hour window; latest execution {}).",
            format_timestamp(Some(latest))
        ),
        None => "PagerDuty Audit Records API is enabled and readable (0 audit records observed in the default 24-hour window).".to_owned(),
    };
    let complete = Coverage::complete();
    (
        AuditTrailAssessment {
            outcome: Outcome::Passed,
            coverage: complete.state(),
            coverage_reasons: complete.reasons().to_vec(),
            plan_gated: false,
            record_count,
            latest_execution_time,
            summary,
        },
        AuditTrailJudgedInputs {
            complete: true,
            record_count,
        },
    )
}

/// Builds the portable [`CheckResult`] for Rule 4 (`pagerduty-audit-trail-available`), attaching
/// compact `.with_judged(...)` on every run.
pub fn audit_trail_result(
    _workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &AuditTrailAssessment,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let (_, judged_inputs) = evaluate_audit_trail(inputs);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();

    let mut observations = vec![Observation {
        key: "audit-trail".to_owned(),
        label: "PagerDuty audit trail".to_owned(),
        detail: assessment.summary.clone(),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    if !judged_inputs.complete
        && inputs
            .missing_scopes
            .iter()
            .any(|scope| scope == SCOPE_AUDIT_RECORDS)
    {
        observations.push(Observation {
            key: format!("scope-{SCOPE_AUDIT_RECORDS}"),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "PagerDuty refused GET /audit/records because the optional {SCOPE_AUDIT_RECORDS} scope was not granted."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let description = if assessment.plan_gated {
        "Audit trail is not on this PagerDuty plan.".to_owned()
    } else if !judged_inputs.complete {
        "PagerDuty account audit trail availability could not be verified.".to_owned()
    } else {
        format!(
            "PagerDuty account audit trail is enabled and readable ({} audit records observed).",
            assessment.record_count
        )
    };

    CheckResult::new(
        Collection {
            rule: AUDIT_TRAIL,
            target: Target {
                id: target_id.to_owned(),
                name: target_name.to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec!["audit_records".to_owned()],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
        },
        assessment.outcome.contract(),
        observations,
        description,
    )
    .with_judged(judged)
}

/// Joined per-incident timing, post-incident review, and follow-up row surfaced on
/// `GET /api/connectors/pagerduty` for the PagerDuty connection screen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyIncidentOverviewRow)]
pub struct IncidentOverviewRow {
    pub incident_id: String,
    #[schema(required = true)]
    pub incident_number: Option<u64>,
    pub title: String,
    pub status: String,
    pub urgency: String,
    #[schema(required = true)]
    pub priority_name: Option<String>,
    #[schema(required = true)]
    pub service_name: Option<String>,
    pub major_incident: bool,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub acknowledged_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub resolved_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub time_to_acknowledge_seconds: Option<u64>,
    #[schema(required = true)]
    pub time_to_resolve_seconds: Option<u64>,
    #[schema(required = true)]
    pub timing_status: Option<IncidentTimingStatus>,
    #[schema(required = true)]
    pub review_status: Option<ReviewCheckStatus>,
    #[schema(required = true)]
    pub review_completed_at: Option<DateTime<Utc>>,
    pub action_items_completed: u32,
    pub action_items_total: u32,
    pub reason: String,
}

/// Builds joined per-incident timing, review, and follow-up rows sorted failing-first and then
/// newest-first for the connection screen.
///
/// Unions Rule 2 (`timings.incidents`) with any Rule 3 (`reviews.incidents`) entry not already
/// evaluated by Rule 2 (for example when `review_lookback_days > incident_lookback_days` or when
/// `incident_logs_error` failed Rule 2 while Rule 3 completed), setting `timing_status: None` on
/// review-only rows and hydrating incident metadata from `inputs`.
pub fn incident_overview_rows(
    timings: &IncidentTimingsAssessment,
    reviews: &PostIncidentReviewsAssessment,
    parameters: &Parameters,
    inputs: &Inputs,
) -> Vec<IncidentOverviewRow> {
    let reviews_by_id: BTreeMap<&str, &PostIncidentReviewRow> = reviews
        .incidents
        .iter()
        .map(|row| (row.incident_id.as_str(), row))
        .collect();
    let incidents_by_id: BTreeMap<&str, &Incident> = dedup_incidents(&inputs.incidents)
        .into_iter()
        .map(|incident| (incident.id.as_str(), incident))
        .collect();
    let services_by_id: BTreeMap<&str, String> = inputs
        .services
        .iter()
        .map(|service| (service.id.as_str(), service_display_name(service)))
        .collect();
    let major_priority_set: Option<BTreeSet<&str>> = parameters
        .major_incident_priorities
        .as_deref()
        .filter(|list| !list.is_empty())
        .map(|list| list.iter().map(String::as_str).collect());

    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    let mut rows: Vec<IncidentOverviewRow> = Vec::with_capacity(
        timings
            .incidents
            .len()
            .saturating_add(reviews.incidents.len()),
    );

    for timing in &timings.incidents {
        if !seen_ids.insert(timing.incident_id.as_str()) {
            continue;
        }
        let review = reviews_by_id.get(timing.incident_id.as_str()).copied();
        let major_incident = review.is_some()
            || match major_priority_set.as_ref() {
                Some(set) => timing
                    .priority_name
                    .as_deref()
                    .is_some_and(|name| set.contains(name.trim().to_ascii_lowercase().as_str())),
                None => timing.urgency.trim().eq_ignore_ascii_case("high"),
            };
        let reason = match review {
            Some(rev) if rev.status != ReviewCheckStatus::Completed => rev.reason.clone(),
            _ => timing.reason.clone(),
        };
        rows.push(IncidentOverviewRow {
            incident_id: timing.incident_id.clone(),
            incident_number: timing.incident_number,
            title: timing.title.clone(),
            status: timing.status.clone(),
            urgency: timing.urgency.clone(),
            priority_name: timing.priority_name.clone(),
            service_name: timing.service_name.clone(),
            major_incident,
            created_at: timing.created_at,
            acknowledged_at: timing.acknowledged_at,
            resolved_at: timing.resolved_at,
            time_to_acknowledge_seconds: timing.time_to_acknowledge_seconds,
            time_to_resolve_seconds: timing.time_to_resolve_seconds,
            timing_status: Some(timing.timing_status),
            review_status: review.map(|rev| rev.status),
            review_completed_at: review.and_then(|rev| rev.review_completed_at),
            action_items_completed: review.map_or(0, |rev| rev.action_items_completed),
            action_items_total: review.map_or(0, |rev| rev.action_items_total),
            reason,
        });
    }

    for review in &reviews.incidents {
        if !seen_ids.insert(review.incident_id.as_str()) {
            continue;
        }
        let raw = incidents_by_id.get(review.incident_id.as_str()).copied();
        let created_at = raw.map_or(review.created_at, |inc| inc.created_at);
        let acknowledged_at = raw.and_then(|inc| {
            inc.log_acknowledged_at
                .or_else(|| inc.acknowledgements.iter().map(|ack| ack.at).min())
        });
        let resolved_at = raw
            .and_then(|inc| inc.resolved_at.or(inc.log_resolved_at))
            .or(review.resolved_at);
        let time_to_acknowledge_seconds = acknowledged_at
            .filter(|&ack| ack >= created_at)
            .and_then(|ack| u64::try_from((ack - created_at).num_seconds()).ok());
        let time_to_resolve_seconds = resolved_at
            .filter(|&res| res >= created_at && acknowledged_at.is_none_or(|ack| res >= ack))
            .and_then(|res| u64::try_from((res - created_at).num_seconds()).ok());
        let service_name = raw.and_then(|inc| {
            inc.service_id
                .as_deref()
                .and_then(|id| services_by_id.get(id).cloned())
                .or_else(|| non_blank(inc.service_summary.as_deref()).map(str::to_owned))
                .or_else(|| non_blank(inc.service_id.as_deref()).map(str::to_owned))
        });

        rows.push(IncidentOverviewRow {
            incident_id: review.incident_id.clone(),
            incident_number: raw
                .and_then(|inc| inc.incident_number)
                .or(review.incident_number),
            title: raw.map_or_else(|| review.title.clone(), incident_display_title),
            status: raw.map_or_else(|| "resolved".to_owned(), |inc| inc.status.clone()),
            urgency: raw.map_or_else(|| review.urgency.clone(), |inc| inc.urgency.clone()),
            priority_name: raw
                .and_then(incident_priority_label)
                .or_else(|| review.priority_name.clone()),
            service_name,
            major_incident: true,
            created_at,
            acknowledged_at,
            resolved_at,
            time_to_acknowledge_seconds,
            time_to_resolve_seconds,
            timing_status: None,
            review_status: Some(review.status),
            review_completed_at: review.review_completed_at,
            action_items_completed: review.action_items_completed,
            action_items_total: review.action_items_total,
            reason: review.reason.clone(),
        });
    }

    rows.sort_by(|a, b| {
        let a_failing = a.timing_status == Some(IncidentTimingStatus::MissingLifecycleTimestamps)
            || matches!(
                a.review_status,
                Some(
                    ReviewCheckStatus::MissingReview
                        | ReviewCheckStatus::ReviewIncomplete
                        | ReviewCheckStatus::FollowUpsIncomplete
                )
            );
        let b_failing = b.timing_status == Some(IncidentTimingStatus::MissingLifecycleTimestamps)
            || matches!(
                b.review_status,
                Some(
                    ReviewCheckStatus::MissingReview
                        | ReviewCheckStatus::ReviewIncomplete
                        | ReviewCheckStatus::FollowUpsIncomplete
                )
            );
        (!a_failing, Reverse(a.created_at), a.incident_id.as_str()).cmp(&(
            !b_failing,
            Reverse(b.created_at),
            b.incident_id.as_str(),
        ))
    });
    rows
}

/// All rule assessments computed from one PagerDuty run receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessments {
    pub service_coverage: ServiceCoverageAssessment,
    pub incident_timings: IncidentTimingsAssessment,
    pub post_incident_reviews: PostIncidentReviewsAssessment,
    pub audit_trail: AuditTrailAssessment,
}

/// Evaluates all four PagerDuty rules from `inputs` under `settings`.
pub fn assess_all(inputs: &Inputs, settings: &RuleSettings) -> Assessments {
    let (service_coverage, _) = evaluate_service_coverage(inputs);
    let (incident_timings, _) = evaluate_incident_timings(inputs, &settings.incident_timings);
    let (post_incident_reviews, _) =
        evaluate_post_incident_reviews(inputs, &settings.post_incident_reviews);
    let (audit_trail, _) = evaluate_audit_trail(inputs);
    Assessments {
        service_coverage,
        incident_timings,
        post_incident_reviews,
        audit_trail,
    }
}

/// Stored record of one PagerDuty run: rule versions, resolved parameters, normalized inputs, and
/// full assessments. Never stores API keys, OAuth client secrets, or bearer tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub rule_versions: Vec<String>,
    pub parameters: Parameters,
    pub inputs: Inputs,
    pub assessments: Assessments,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: &RuleSettings) -> Self {
        let parameters = settings.parameters();
        let assessments = assess_all(&inputs, settings);
        Self {
            rule_versions: vec![
                SERVICE_ONCALL_COVERAGE_VERSION.to_owned(),
                INCIDENT_TIMINGS_VERSION.to_owned(),
                POST_INCIDENT_REVIEWS_VERSION.to_owned(),
                AUDIT_TRAIL_VERSION.to_owned(),
            ],
            parameters,
            inputs,
            assessments,
        }
    }

    /// Recomputes every rule assessment offline from stored inputs under `settings` with zero
    /// network or database calls.
    pub fn replay(&self, settings: &RuleSettings) -> Assessments {
        assess_all(&self.inputs, settings)
    }
}
