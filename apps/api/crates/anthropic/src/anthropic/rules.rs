//! Organization membership and active API keys. Only the local receipt holds the HR snapshot.
use super::client::{Data, KeyScope};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        leavers,
        portable::{self, Judge, Judged},
        settle,
    },
    hr_roster::Roster,
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub const READ_PERMISSION: &str = "Claude Console Admin API key";
pub const RULES: [RuleIdentity; 2] = [
    RuleIdentity {
        id: "anthropic.leavers-removed",
        version: "anthropic.leavers-removed@1",
        provider: Provider::Anthropic,
        permissions: &[READ_PERMISSION],
        check_prefix: "anthropic-leavers",
        record_addressed: true,
        title: "Anthropic leaver access",
        statement: "Remove organization membership and pending invitations after the approved grace period.",
    },
    RuleIdentity {
        id: "anthropic.api-keys",
        version: "anthropic.api-keys@1",
        provider: Provider::Anthropic,
        permissions: &[READ_PERMISSION],
        check_prefix: "anthropic-api-keys",
        record_addressed: true,
        title: "Anthropic API key age and ownership",
        statement: "Every active API key must have a user or service account principal and be within the configured age limit.",
    },
];
pub const CATALOG: [CatalogRule; 2] = [
    CatalogRule {
        rule: RULES[0],
        resource_scope: "Claude Console organization members and pending, unexpired invitations.",
        how_to_fix: "Remove the listed members and revoke pending invitations in Claude Console. Review matching work emails and refresh the HR roster.",
        versions: &[RuleVersion {
            version: RULES[0].version,
            checks: "Matches members and open invitations to leavers by work email, ignoring case, using the recorded HR roster.",
            passes_when: "The lists and roster are complete, the roster is current, both limits are set, at least one leaver has no access and none has access past the grace period.",
            fails_when: "A leaver still has access or an open invitation after the grace period.",
            insufficient_when: "A page, setting or current roster is missing, or a match is ambiguous. A complete run with no leavers due is not applicable.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[1],
        resource_scope: "All active organization API keys, including admin and workspace keys.",
        how_to_fix: "Replace unbound keys with user or service account keys where supported. Rotate old keys, switch callers and disable the originals.",
        versions: &[RuleVersion {
            version: RULES[1].version,
            checks: "Compares creation time with the operator's maximum age and checks principal binding. A creator alone does not establish ownership.",
            passes_when: "At least one active key was read, every active key has a principal and none exceeds the configured age.",
            fails_when: "An active key has a null principal or exceeds the configured age.",
            insufficient_when: "Collection is incomplete, no key is active, a creation time is in the future, or the age limit is unset and no failure is established.",
            ..RuleVersion::BASE
        }],
    },
];
const AGE: &str = "max_key_age_days";
pub const PARAMETERS: [RuleParameters; 2] = [
    RuleParameters {
        rule_id: RULES[0].id,
        parameters: &[
            leavers::grace_days_parameter("Days after the end date to remove Anthropic access."),
            leavers::max_roster_age_days_parameter(
                "Oldest HR roster to use for Anthropic access checks, in days.",
            ),
        ],
    },
    RuleParameters {
        rule_id: RULES[1].id,
        parameters: &[Parameter {
            key: AGE,
            label: "Maximum API key age",
            description: "Maximum age of an active Anthropic API key in days.",
            kind: Kind::Days,
            default: None,
            valid_name: test_settings::valid_positive_days,
            name_hint: "",
            ignore_case: false,
        }],
    },
];
pub const JUDGES: [Judge; 2] = [
    Judge {
        rule_id: RULES[0].id,
        rule_version: RULES[0].version,
        judge: |j| leavers::judge_leavers_v2(j, PARAMETERS[0].parameters),
    },
    Judge {
        rule_id: RULES[1].id,
        rule_version: RULES[1].version,
        judge: judge_keys,
    },
];
pub async fn resolve(
    db: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<[Settings; 2], sqlx::Error> {
    Ok([
        test_settings::resolve(db, workspace, &PARAMETERS[0]).await?,
        test_settings::resolve(db, workspace, &PARAMETERS[1]).await?,
    ])
}
#[derive(Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as=AnthropicParameters)]
pub struct Parameters {
    #[schema(required = true)]
    pub leaver_grace_days: Option<u16>,
    #[schema(required = true)]
    pub max_roster_age_days: Option<u16>,
    #[schema(required = true)]
    pub max_key_age_days: Option<u16>,
}
impl Parameters {
    pub fn from_settings(s: &[Settings; 2]) -> Self {
        Self {
            leaver_grace_days: s[0].days(leavers::LEAVER_GRACE_DAYS_KEY),
            max_roster_age_days: s[0].days(leavers::MAX_ROSTER_AGE_DAYS_KEY),
            max_key_age_days: s[1].days(AGE),
        }
    }
    pub fn missing(&self, i: usize) -> Vec<String> {
        PARAMETERS[i]
            .parameters
            .iter()
            .filter(|p| match p.key {
                AGE => self.max_key_age_days.is_none(),
                leavers::LEAVER_GRACE_DAYS_KEY => self.leaver_grace_days.is_none(),
                _ => self.max_roster_age_days.is_none(),
            })
            .map(|p| p.key.to_owned())
            .collect()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceError {
    SecretUnreadable,
    Authentication,
    PermissionDenied,
    NotFound,
    RateLimited,
    PaginationGap,
    Unavailable,
    InvalidResponse,
    ResponseTooLarge,
}
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::SecretUnreadable
        | SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AnthropicOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::NotApplicable => ContractOutcome::NotApplicable,
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}
/// The error that held back the most: a failed organization or member read, else a failed API
/// key read.
pub fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs
        .source_error
        .or(inputs.keys_source_error)
        .or_else(|| {
            matches!(inputs.data.key_scope, KeyScope::NonAdmin)
                .then_some(SourceError::PermissionDenied)
        })
}
pub fn permission_granted(inputs: &Inputs) -> Option<bool> {
    match primary_source_error(inputs) {
        None => Some(true),
        Some(SourceError::PermissionDenied | SourceError::Authentication) => Some(false),
        _ => None,
    }
}
/// Why the latest run read less than it should, and what to change, with Anthropic's own words
/// when it refused a read.
pub fn health_reason(inputs: &Inputs) -> Option<String> {
    let reason = match (inputs.source_error, inputs.keys_source_error) {
        (Some(error), _) => source_error_reason(error),
        (None, Some(SourceError::PermissionDenied)) => KEYS_REFUSED.to_owned(),
        (None, Some(error)) => source_error_reason(error),
        (None, None) if matches!(inputs.data.key_scope, KeyScope::NonAdmin) => {
            return Some(inputs.data.key_scope.summary());
        }
        (None, None) => return None,
    };
    Some(match &inputs.data.refusal {
        Some(refusal) if !refusal.message.trim().is_empty() => format!(
            "{reason} Anthropic answered on {}: \"{}\"",
            refusal.read,
            refusal.message.trim()
        ),
        _ => reason,
    })
}
/// Anthropic read the members but refused the API key list.
const KEYS_REFUSED: &str = "Anthropic let this key read members but not API keys, so only the leaver test ran. Use an Admin API key from Claude Console > Settings > Admin keys, created by an organization admin.";
pub fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::SecretUnreadable => {
            "The Anthropic Admin API key file is unreadable or invalid."
        }
        SourceError::Authentication => "Anthropic rejected the Admin API key.",
        SourceError::NotFound => "Anthropic found no organization with this ID for this key. Copy the organization ID from Claude Console > Settings > Organization.",
        SourceError::PermissionDenied => "Anthropic refused this key access to the organization's members. Use an Admin API key from Claude Console > Settings > Admin keys, created by an organization admin.",
        SourceError::RateLimited => "Anthropic rate limited the collection.",
        SourceError::PaginationGap => "An Anthropic page was missing or repeated.",
        SourceError::InvalidResponse => "Anthropic returned incomplete or invalid fields.",
        SourceError::ResponseTooLarge => "An Anthropic response exceeded the size limit.",
        SourceError::Unavailable => "The Anthropic Admin API was unavailable.",
    }
    .to_owned()
}

#[derive(Serialize, Deserialize)]
pub struct Inputs {
    pub target: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub roster: Option<Roster>,
    pub data: Data,
    pub source_error: Option<SourceError>,
    /// Why the API key list could not be read while the members could; it holds back only the
    /// API key test.
    #[serde(default)]
    pub keys_source_error: Option<SourceError>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFacts {
    active: usize,
    unbound: usize,
    oldest: Option<DateTime<Utc>>,
    future: bool,
}
impl KeyFacts {
    fn outcome(&self, now: DateTime<Utc>, days: Option<u16>) -> ContractOutcome {
        if self.unbound > 0
            || self
                .oldest
                .zip(days)
                .is_some_and(|(t, d)| too_old(t, now, d))
        {
            ContractOutcome::Failed
        } else if self.active == 0 || days.is_none() || self.future {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}
fn too_old(created: DateTime<Utc>, now: DateTime<Utc>, days: u16) -> bool {
    now.signed_duration_since(created) > chrono::Duration::days(i64::from(days))
}
fn judge_keys(j: &Judged<'_>) -> Option<ContractOutcome> {
    let facts: KeyFacts = serde_json::from_value(j.judged.clone()).ok()?;
    if !j.settings.conforms(PARAMETERS[1].parameters)
        || facts.unbound > facts.active
        || facts.oldest.is_some() != (facts.active > 0)
        || (facts.future && facts.active == 0)
        || (!facts.future && facts.oldest.is_some_and(|t| t > j.finished_at))
    {
        return None;
    }
    Some(facts.outcome(j.finished_at, j.settings.days(AGE)))
}

#[derive(Serialize, Deserialize, ToSchema)]
#[schema(as=AnthropicAssessment)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub rule_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub failing_resources: Vec<FailingResource>,
}
struct Evaluation {
    judged: serde_json::Value,
    failures: Vec<FailingResource>,
    outcome: ContractOutcome,
    coverage: Coverage,
    summary: String,
}
fn evaluate_keys(inputs: &Inputs) -> Evaluation {
    let mut facts = KeyFacts::default();
    let mut failures = Vec::new();
    let days = inputs.parameters.max_key_age_days;
    let now = inputs.observed_at;
    for key in inputs.data.keys.iter().filter(|k| k.status == "active") {
        facts.active += 1;
        facts.oldest = Some(
            facts
                .oldest
                .map_or(key.created_at, |old| old.min(key.created_at)),
        );
        facts.future |= key.created_at > now;
        if key.principal.is_none() {
            facts.unbound += 1;
        }
        if key.principal.is_none() || days.is_some_and(|d| too_old(key.created_at, now, d)) {
            failures.push(FailingResource::new(format!("api-key/{}", key.id), &key.id));
        }
    }
    let mut coverage = Coverage::complete();
    if matches!(inputs.data.key_scope, KeyScope::NonAdmin) {
        coverage = coverage.and(true, CoverageReason::MissingPermission);
    }
    if facts.future {
        coverage = coverage.and(true, CoverageReason::NotStated)
    }
    Evaluation {
        outcome: facts.outcome(now, days),
        judged: serde_json::json!(facts),
        summary: format!(
            "{} {} active keys, {} without a principal, {} outside policy.",
            inputs.data.key_scope.summary(),
            facts.active,
            facts.unbound,
            failures.len()
        ),
        failures,
        coverage,
    }
}
fn evaluate_access(inputs: &Inputs) -> Evaluation {
    let now = inputs.observed_at;
    let gap = |at, reason| Evaluation {
        outcome: ContractOutcome::InsufficientEvidence,
        judged: serde_json::json!(leavers::LeaverInputs::unevaluated(at)),
        failures: vec![],
        coverage: Coverage::complete().and(false, reason),
        summary: "A complete, current HR roster and organization listing are required.".to_owned(),
    };
    let Some(roster) = inputs
        .roster
        .as_ref()
        .filter(|r| r.complete && !leavers::roster_is_in_future(r.as_of, now))
    else {
        let reason = if inputs.roster.is_none() {
            CoverageReason::NoPeopleRoster
        } else {
            CoverageReason::UnconfirmedRoster
        };
        return gap(None, reason);
    };
    if let Some(error) = inputs.source_error {
        return gap(None, coverage_reason(error));
    }
    if inputs.data.users.is_empty() {
        return gap(None, CoverageReason::NotStated);
    }
    if inputs
        .parameters
        .max_roster_age_days
        .is_some_and(|d| leavers::roster_is_stale(roster.as_of, now, d.into()))
    {
        return gap(Some(roster.as_of), CoverageReason::UnconfirmedRoster);
    }
    let mut accounts = inputs.data.users.clone();
    accounts.extend(
        inputs
            .data
            .invites
            .iter()
            .filter(|a| {
                a.status.as_deref() == Some("pending") && a.expires_at.is_some_and(|t| t > now)
            })
            .cloned(),
    );
    let result = leavers::evaluate_with_conflicts(
        &accounts,
        &roster.people,
        &roster.conflicts,
        inputs.parameters.leaver_grace_days.map(u32::from),
        now.date_naive(),
    );
    let mut failures = Vec::new();
    let mut coverage = Coverage::complete();
    if !roster.conflicts.is_empty() || result.leavers.iter().any(|l| l.standing.undecided()) {
        coverage = coverage.and(true, CoverageReason::UnconfirmedRoster)
    }
    let outcome = if inputs.parameters.max_roster_age_days.is_none() {
        ContractOutcome::InsufficientEvidence
    } else {
        for item in &result.leavers {
            if item.standing == leavers::Standing::ActiveAfterGrace
                && let Some(account) = item.account
            {
                let kind = if account.status.is_some() {
                    "invite"
                } else {
                    "user"
                };
                failures.push(FailingResource::new(
                    format!("{kind}/{}", account.id),
                    &account.email,
                ));
            }
        }
        result.outcome
    };
    Evaluation {
        outcome,
        judged: serde_json::json!(leavers::LeaverInputs::evaluated_v2(
            &result,
            roster.as_of,
            roster.conflicts.len()
        )),
        summary: format!(
            "{} leavers assessed against members and open invitations. {} still have access after grace.",
            result.leavers.len(),
            failures.len()
        ),
        failures,
        coverage,
    }
}

impl Inputs {
    fn evaluate(&self, i: usize) -> Evaluation {
        let mut e = if i == 0 {
            evaluate_access(self)
        } else {
            evaluate_keys(self)
        };
        if let Some(error) = self.source_error {
            e.coverage = e
                .coverage
                .and(!self.data.users.is_empty(), coverage_reason(error));
            e.summary = source_error_reason(error);
        } else if i == 1
            && let Some(error) = self.keys_source_error
        {
            e.coverage = e.coverage.and(false, coverage_reason(error));
            e.summary = health_reason(self).unwrap_or_else(|| source_error_reason(error));
        }
        if !self.parameters.missing(i).is_empty() && e.outcome != ContractOutcome::Failed {
            e.coverage = e.coverage.and(true, CoverageReason::SettingNotSet);
        }
        e
    }
    pub fn assessment(&self, i: usize) -> Assessment {
        let e = self.evaluate(i);
        Assessment {
            rule_id: RULES[i].id.to_owned(),
            outcome: match settle(&e.coverage, e.outcome) {
                ContractOutcome::Passed => Outcome::Passed,
                ContractOutcome::Failed => Outcome::Failed,
                ContractOutcome::NotApplicable => Outcome::NotApplicable,
                ContractOutcome::InsufficientEvidence => Outcome::InsufficientEvidence,
            },
            coverage: e.coverage.state(),
            coverage_reasons: e.coverage.reasons().to_vec(),
            missing_parameters: self.parameters.missing(i),
            failing_resources: e.failures,
        }
    }
    pub fn result(
        &self,
        workspace: &str,
        i: usize,
        settings: Settings,
        started_at: DateTime<Utc>,
    ) -> CheckResult {
        let e = self.evaluate(i);
        let rule = RULES[i];
        let source = "Anthropic Admin API";
        // Keep the all-or-nothing resource list separate from the bounded observation list.
        let resources = (e.coverage.state() == CoverageState::Complete
            && self.parameters.missing(i).is_empty())
        .then(|| e.failures.clone());
        let result = portable::fit_check(workspace, e.failures.len().min(100), |keep| {
            let mut facts = vec![Observation {
                key: "summary".into(),
                label: rule.title.into(),
                detail: e.summary.clone(),
                source: source.into(),
                observed_at: self.observed_at,
            }];
            for r in e.failures.iter().take(keep) {
                facts.push(Observation {
                    key: format!("failed-{}", r.id),
                    label: r.name.clone(),
                    detail: rule.statement.into(),
                    source: source.into(),
                    observed_at: self.observed_at,
                });
            }
            CheckResult::new(
                Collection {
                    rule,
                    target: Target::named(
                        self.target.clone(),
                        self.data.organization_name.as_deref(),
                        format!("Anthropic {}", self.target),
                    ),
                    run: CollectionRun {
                        requested_scope: ["users", "invites", "api_keys"]
                            .map(str::to_owned)
                            .to_vec(),
                        window_from: None,
                        as_of: self.observed_at,
                        collector_version: "anthropic-collector@1",
                        started_at,
                        finished_at: self.observed_at,
                    },
                    coverage: e.coverage.clone(),
                },
                e.outcome,
                facts,
                rule.title.into(),
            )
            .with_judged(e.judged.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(self.parameters.missing(i))
        });
        portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
    }
}

#[derive(Serialize, Deserialize)]
pub struct Receipt {
    versions: [String; 2],
    pub inputs: Inputs,
}
impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        Self {
            inputs,
            versions: RULES.map(|r| r.version.to_owned()),
        }
    }
    pub fn replay(&self) -> Option<[Assessment; 2]> {
        (self.versions == RULES.map(|r| r.version))
            .then(|| [self.inputs.assessment(0), self.inputs.assessment(1)])
    }
    pub fn overall_outcome(&self) -> Outcome {
        let Some(results) = self.replay() else {
            return Outcome::InsufficientEvidence;
        };
        if results.iter().any(|r| r.outcome == Outcome::Failed) {
            Outcome::Failed
        } else if results
            .iter()
            .all(|r| matches!(r.outcome, Outcome::Passed | Outcome::NotApplicable))
        {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        }
    }
}
