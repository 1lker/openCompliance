//! PagerDuty compliance rules as pure functions of what one run read.
//!
//! Every run persists a full [`Receipt`] carrying normalized inputs and no secrets or tokens, and
//! every recorded check carries compact [`ServiceCoverageJudgedInputs`] so both
//! [`Receipt::replay`] and portable connector-check replay (`Bundle::replay_judged`) reproduce the
//! exact verdict offline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    Failure,
    auth::{
        SCOPE_ESCALATION_POLICIES, SCOPE_ONCALLS, SCOPE_SCHEDULES, SCOPE_SERVICES, SCOPE_USERS,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable::{self, Judge, Judged},
    },
    test_settings::Settings,
};

pub const SOURCE: &str = "PagerDuty REST API v2";
pub const COLLECTOR_VERSION: &str = "pagerduty-collector@1";

pub const SERVICE_ONCALL_COVERAGE_ID: &str = "pagerduty-service-oncall-coverage";
pub const SERVICE_ONCALL_COVERAGE_VERSION: &str = "pagerduty-service-oncall-coverage@1";

/// Read-only PagerDuty scopes needed by Rule 1 (`pagerduty-service-oncall-coverage`).
pub const SERVICE_ONCALL_SCOPES: [&str; 5] = [
    SCOPE_SERVICES,
    SCOPE_ESCALATION_POLICIES,
    SCOPE_SCHEDULES,
    SCOPE_ONCALLS,
    SCOPE_USERS,
];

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

/// Alias for the primary Stage 1 rule identity.
pub const RULE: RuleIdentity = SERVICE_ONCALL_COVERAGE;

pub const CATALOG_SERVICE_ONCALL_COVERAGE: CatalogRule = CatalogRule {
    rule: SERVICE_ONCALL_COVERAGE,
    resource_scope: "All enabled services in the connected PagerDuty account, joined with escalation policies, on-call schedules, active on-call assignments, and users.",
    how_to_fix: "Assign each listed PagerDuty service to an escalation policy that targets an on-call schedule with an active responder rotation right now, rather than leaving the policy without a schedule or paging only direct users. When evidence is insufficient, grant the read-only scopes (services.read, escalation_policies.read, schedules.read, oncalls.read, users.read) or a Read-only General Access API key and run the check again.",
    versions: &[RuleVersion {
        version: SERVICE_ONCALL_COVERAGE_VERSION,
        checks: "Lists all services (GET /services), escalation policies (GET /escalation_policies), on-call schedules (GET /schedules), current on-call assignments (GET /oncalls), and users (GET /users) in the PagerDuty account, then checks that every enabled service resolves to an escalation policy targeting an on-call schedule (v2 schedule or v3 shift-based schedule) with an active responder on call at the observation time.",
        passes_when: "All five PagerDuty listings were read in full, at least one enabled service exists, and every enabled service has an escalation policy targeting an on-call schedule with at least one active on-call responder.",
        fails_when: "All five PagerDuty listings were read in full and at least one enabled service is missing its escalation policy, references an escalation policy with no valid on-call schedule (such as direct-user-only targets), or has no active on-call responder on its schedule at the observation time.",
        insufficient_when: "Credentials were refused or unreadable, a required scope was not granted, PagerDuty rate-limited requests beyond the retry budget, a listing truncated or exceeded PagerDuty's 10,000-record classic pagination ceiling, PagerDuty was unreachable or returned invalid data, or the account has zero enabled services.",
    }],
};

pub const CATALOG: [CatalogRule; 1] = [CATALOG_SERVICE_ONCALL_COVERAGE];
pub const RULES: [RuleIdentity; 1] = [SERVICE_ONCALL_COVERAGE];

/// Offline replay judge for [`SERVICE_ONCALL_COVERAGE`].
pub const JUDGE_SERVICE_ONCALL_COVERAGE: Judge = Judge {
    rule_id: SERVICE_ONCALL_COVERAGE.id,
    rule_version: SERVICE_ONCALL_COVERAGE.version,
    judge: judge_service_coverage,
};

/// Alias for the Stage 1 replay judge.
pub const JUDGE: Judge = JUDGE_SERVICE_ONCALL_COVERAGE;
pub const JUDGES: [Judge; 1] = [JUDGE_SERVICE_ONCALL_COVERAGE];

/// Why a PagerDuty REST API v2 listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutySourceError)]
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
        SourceError::Authentication | SourceError::Unavailable | SourceError::InvalidResponse => {
            CoverageReason::SourceUnavailable
        }
    }
}

pub(crate) fn failure_coverage_reason(failure: Failure) -> CoverageReason {
    match failure {
        Failure::RateLimited => CoverageReason::RateLimit,
        Failure::SecretUnreadable | Failure::TokenRefused | Failure::TokenUnavailable => {
            CoverageReason::SourceUnavailable
        }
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
    if errors.contains(&SourceError::Unavailable) || errors.contains(&SourceError::InvalidResponse)
    {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    if errors.contains(&SourceError::PlanNotIncluded) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::OutOfLicence),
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

/// Operator parameters resolved for PagerDuty rules (Rule 1 requires none; Rules 2-3 use lookback
/// days and optional major-incident priority names).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyParameters)]
pub struct Parameters {
    /// Lookback window in days for incident checks; populated in Stage 2.
    #[schema(required = true)]
    pub incident_lookback_days: Option<u16>,
    /// Optional major-incident priority names; null uses PagerDuty's built-in `urgency == "high"`.
    #[schema(required = true)]
    pub major_incident_priorities: Option<Vec<String>>,
}

/// One PagerDuty service read from `GET /services`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyService)]
pub struct Service {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub summary: Option<String>,
    pub status: String,
    #[schema(required = true)]
    pub escalation_policy_id: Option<String>,
    #[schema(required = true)]
    pub escalation_policy_summary: Option<String>,
}

/// One target inside an escalation policy rule (`schedule_reference`, `schedule_v3_reference`,
/// `user_reference`, etc.).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyEscalationTarget)]
pub struct EscalationTarget {
    pub id: String,
    pub kind: String,
    #[schema(required = true)]
    pub summary: Option<String>,
}

/// One level of an escalation policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyEscalationRule)]
pub struct EscalationRule {
    #[schema(required = true)]
    pub id: Option<String>,
    #[schema(required = true)]
    pub escalation_delay_in_minutes: Option<u32>,
    pub targets: Vec<EscalationTarget>,
}

/// One PagerDuty escalation policy read from `GET /escalation_policies`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyEscalationPolicy)]
pub struct EscalationPolicy {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub summary: Option<String>,
    pub escalation_rules: Vec<EscalationRule>,
}

/// Minimal user reference listed inside a schedule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyUserReference)]
pub struct UserReference {
    pub id: String,
    #[schema(required = true)]
    pub summary: Option<String>,
}

/// One PagerDuty v2 on-call schedule read from `GET /schedules`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyScheduleResource)]
pub struct Schedule {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub summary: Option<String>,
    #[schema(required = true)]
    pub time_zone: Option<String>,
    pub users: Vec<UserReference>,
}

/// One active on-call assignment read from `GET /oncalls`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyOncall)]
pub struct Oncall {
    #[schema(required = true)]
    pub escalation_policy_id: Option<String>,
    #[schema(required = true)]
    pub escalation_policy_summary: Option<String>,
    #[schema(required = true)]
    pub escalation_level: Option<u32>,
    #[schema(required = true)]
    pub schedule_id: Option<String>,
    #[schema(required = true)]
    pub schedule_kind: Option<String>,
    #[schema(required = true)]
    pub schedule_summary: Option<String>,
    #[schema(required = true)]
    pub user_id: Option<String>,
    #[schema(required = true)]
    pub user_summary: Option<String>,
    #[schema(required = true)]
    pub start: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub end: Option<DateTime<Utc>>,
}

/// One PagerDuty user read from `GET /users`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyUser)]
pub struct User {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub summary: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub user_role: Option<String>,
}

/// Complete normalized PagerDuty inputs captured by one run (no secrets or tokens).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyInputs)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    #[schema(required = true)]
    pub window_from: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub failure: Option<Failure>,
    pub services: Vec<Service>,
    #[schema(required = true)]
    pub services_error: Option<SourceError>,
    pub escalation_policies: Vec<EscalationPolicy>,
    #[schema(required = true)]
    pub escalation_policies_error: Option<SourceError>,
    pub schedules: Vec<Schedule>,
    #[schema(required = true)]
    pub schedules_error: Option<SourceError>,
    pub oncalls: Vec<Oncall>,
    #[schema(required = true)]
    pub oncalls_error: Option<SourceError>,
    pub users: Vec<User>,
    #[schema(required = true)]
    pub users_error: Option<SourceError>,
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
        if !self.complete {
            return self.enabled_services == 0
                && self.covered_services == 0
                && self.failing_services == 0;
        }
        self.covered_services.checked_add(self.failing_services) == Some(self.enabled_services)
    }

    fn outcome(&self) -> ContractOutcome {
        if !self.complete || self.enabled_services == 0 {
            ContractOutcome::InsufficientEvidence
        } else if self.failing_services > 0 {
            ContractOutcome::Failed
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
        .or_else(|| non_blank(user.email.as_deref()))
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
        return incomplete_service_coverage(coverage);
    }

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

fn rebuilt_coverage(state: CoverageState, reasons: &[CoverageReason]) -> Coverage {
    let observed_any = state == CoverageState::Partial;
    reasons
        .iter()
        .fold(Coverage::complete(), |coverage, reason| {
            coverage.and(observed_any, *reason)
        })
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

    let summary_detail = if !judged_inputs.complete {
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

    let mut listed: Vec<&ServiceCoverageRow> = assessment.services.iter().collect();
    listed.sort_by_key(|row| match row.status {
        ServiceCoverageStatus::Covered => 1,
        ServiceCoverageStatus::MissingEscalationPolicy
        | ServiceCoverageStatus::NoSchedule
        | ServiceCoverageStatus::NoActiveOncall => 0,
    });

    let description = if !judged_inputs.complete {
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
    keeping(fitting)
}

/// All rule assessments computed from one PagerDuty run receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyAssessments)]
pub struct Assessments {
    pub service_coverage: ServiceCoverageAssessment,
}

/// Evaluates all PagerDuty rules from `inputs` under `settings`.
pub fn assess_all(inputs: &Inputs, _settings: &Settings) -> Assessments {
    let (service_coverage, _) = evaluate_service_coverage(inputs);
    Assessments { service_coverage }
}

/// Stored record of one PagerDuty run: rule versions, normalized inputs, and full assessments.
/// Never stores API keys, OAuth client secrets, or bearer tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyReceipt)]
pub struct Receipt {
    pub rule_versions: Vec<String>,
    pub inputs: Inputs,
    pub assessments: Assessments,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        let assessments = assess_all(&inputs, settings);
        Self {
            rule_versions: vec![SERVICE_ONCALL_COVERAGE_VERSION.to_owned()],
            inputs,
            assessments,
        }
    }

    /// Recomputes every rule assessment offline from stored inputs under `settings` with zero
    /// network or database calls.
    pub fn replay(&self, settings: &Settings) -> Assessments {
        assess_all(&self.inputs, settings)
    }
}
