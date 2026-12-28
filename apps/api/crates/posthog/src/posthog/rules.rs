//! Versioned PostHog rules. Receipts retain typed signals, resource identifiers and the names
//! PostHog reports for them: the email and role of each administrator and owner, and organization,
//! project and domain names.
use crate::connector_contract::{
    CheckFinding, CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
    FAILING_RESOURCES_MAX, FailingResource, FindingUnit, Observation, Outcome as ContractOutcome,
    Provider, RuleIdentity, Target,
    catalog::{CatalogRule, RuleVersion},
    portable::{self, Judge, Judged},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
const COUNT: usize = 8;
pub const RULES: [RuleIdentity; COUNT] = [
    RuleIdentity {
        id: "posthog.privileged-two-factor",
        version: "posthog.privileged-two-factor@1",
        provider: Provider::Posthog,
        permissions: &["organization_member:read", "organization:read"],
        check_prefix: "posthog-privileged-two-factor",
        record_addressed: true,
        title: "PostHog privileged accounts use two-factor authentication",
        statement: "Every administrator and owner has two-factor authentication enabled and an owner is present.",
    },
    RuleIdentity {
        id: "posthog.require-two-factor",
        version: "posthog.require-two-factor@2",
        provider: Provider::Posthog,
        permissions: &["organization:read"],
        check_prefix: "posthog-require-two-factor",
        record_addressed: true,
        title: "PostHog organization requires two-factor authentication",
        statement: "The organization requires two-factor authentication.",
    },
    RuleIdentity {
        id: "posthog.restrict-invitations",
        version: "posthog.restrict-invitations@1",
        provider: Provider::Posthog,
        permissions: &["organization:read"],
        check_prefix: "posthog-restrict-invitations",
        record_addressed: true,
        title: "PostHog invitations are restricted to administrators and owners",
        statement: "Members cannot invite other people.",
    },
    RuleIdentity {
        id: "posthog.domain-sso",
        version: "posthog.domain-sso@1",
        provider: Provider::Posthog,
        permissions: &["organization:read"],
        check_prefix: "posthog-domain-sso",
        record_addressed: true,
        title: "PostHog verified domains have an SSO enforcement setting",
        statement: "At least one verified domain exists and each names a recognized SSO provider.",
    },
    RuleIdentity {
        id: "posthog.discard-ips",
        version: "posthog.discard-ips@1",
        provider: Provider::Posthog,
        permissions: &["project:read"],
        check_prefix: "posthog-discard-ips",
        record_addressed: true,
        title: "PostHog project discards client IP addresses",
        statement: "Discard client IP data is enabled.",
    },
    RuleIdentity {
        id: "posthog.recording-disabled",
        version: "posthog.recording-disabled@1",
        provider: Provider::Posthog,
        permissions: &["project:read"],
        check_prefix: "posthog-recording-disabled",
        record_addressed: true,
        title: "PostHog session recording is disabled",
        statement: "The project has session recording turned off.",
    },
    RuleIdentity {
        id: "posthog.event-retention",
        version: "posthog.event-retention@2",
        provider: Provider::Posthog,
        permissions: &["project:read"],
        check_prefix: "posthog-event-retention",
        record_addressed: true,
        title: "PostHog project has a finite event query window",
        statement: "PostHog reports a positive event retention period in months.",
    },
    RuleIdentity {
        id: "posthog.default-access",
        version: "posthog.default-access@1",
        provider: Provider::Posthog,
        permissions: &["access_control:read", "project:read"],
        check_prefix: "posthog-default-access",
        record_addressed: true,
        title: "PostHog default project access is restricted",
        statement: "The default project access level is No access.",
    },
];
pub const CATALOG: [CatalogRule; COUNT] = [
    CatalogRule {
        rule: RULES[0],
        resource_scope: "Owners and administrators in one organization",
        how_to_fix: "Enable two-factor authentication for each listed administrator and owner.",
        versions: &[RuleVersion {
            version: RULES[0].version,
            checks: "Reads organization membership IDs, levels and is_2fa_enabled.",
            passes_when: "Every administrator and owner has two-factor authentication enabled and an owner is present.",
            fails_when: "An administrator or owner has two-factor authentication disabled.",
            insufficient_when: "The key or required read scope is unavailable, the response is incomplete or inconsistent, the setting is missing or unknown, or no applicable resource is visible.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[1],
        resource_scope: "One organization",
        how_to_fix: "Require two-factor authentication in organization security settings on a plan that supports enforcement.",
        versions: &[
            RuleVersion {
                version: RULES[1].version,
                checks: "Reads enforce_2fa. PostHog enforces two-factor authentication only when it is true; an empty value is off.",
                passes_when: "The organization requires two-factor authentication.",
                fails_when: "The organization does not require two-factor authentication.",
                insufficient_when: "The key or required read scope is unavailable, the response is incomplete or inconsistent, the setting is missing or unknown, or no applicable resource is visible.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "posthog.require-two-factor@1",
                checks: "Reads enforce_2fa.",
                passes_when: "The organization requires two-factor authentication.",
                fails_when: "The organization explicitly disables enforcement.",
                insufficient_when: "The key or required read scope is unavailable, the response is incomplete or inconsistent, the setting is missing or unknown, or no applicable resource is visible.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: RULES[2],
        resource_scope: "One organization",
        how_to_fix: "Turn off Members can invite in organization settings.",
        versions: &[RuleVersion {
            version: RULES[2].version,
            checks: "Reads members_can_invite.",
            passes_when: "Members cannot invite other people.",
            fails_when: "Members may invite other people.",
            insufficient_when: "The key or required read scope is unavailable, the response is incomplete or inconsistent, the setting is missing or unknown, or no applicable resource is visible.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[3],
        resource_scope: "Verified authentication domains of one PostHog Cloud organization",
        how_to_fix: "Verify the authentication domain and configure SSO enforcement for it after testing the identity provider.",
        versions: &[RuleVersion {
            version: RULES[3].version,
            checks: "Reads is_verified and sso_enforcement for each domain. Self-hosted enforcement is outside this API.",
            passes_when: "At least one verified domain exists and each names a recognized SSO provider.",
            fails_when: "A verified domain has an empty enforcement setting.",
            insufficient_when: "The key or required read scope is unavailable, the response is incomplete or inconsistent, the setting is missing or unknown, or no applicable resource is visible.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[4],
        resource_scope: "One project",
        how_to_fix: "Enable Discard client IP data in the project privacy settings.",
        versions: &[RuleVersion {
            version: RULES[4].version,
            checks: "Reads anonymize_ips on the selected project.",
            passes_when: "Discard client IP data is enabled.",
            fails_when: "Discard client IP data is disabled.",
            insufficient_when: "The key or required read scope is unavailable, the response is incomplete or inconsistent, the setting is missing or unknown, or no applicable resource is visible.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[5],
        resource_scope: "One project",
        how_to_fix: "Turn off session recording in the project replay settings if recordings are unnecessary.",
        versions: &[RuleVersion {
            version: RULES[5].version,
            checks: "Reads session_recording_opt_in. This checks the project switch only, not individual consent or SDK behavior.",
            passes_when: "The project has session recording turned off.",
            fails_when: "The project has session recording turned on.",
            insufficient_when: "The key or required read scope is unavailable, the response is incomplete or inconsistent, the setting is missing or unknown, or no applicable resource is visible.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[6],
        resource_scope: "One project",
        how_to_fix: "Review the impact on existing data before choosing a finite event retention period for the project or organization.",
        versions: &[
            RuleVersion {
                version: RULES[6].version,
                checks: "Reads events_retention after verifying project ownership: the queryable window, the period set for the project or organization with its scheduled cleanup, and PostHog's default period with whether its cleanup deletes past it.",
                passes_when: "A finite period applies to the project's events: PostHog enforces a queryable window, a set period has a cleanup scheduled, or PostHog's cleanup deletes events past its default period.",
                fails_when: "PostHog reports that no period deletes the project's events.",
                insufficient_when: "The project could not be verified, the read failed or the response omitted a field or returned an unknown value.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "posthog.event-retention@1",
                checks: "Reads retention_months from events_retention after verifying project ownership. This does not establish deletion.",
                passes_when: "PostHog reports a positive event retention period in months.",
                fails_when: "PostHog explicitly reports no retention period.",
                insufficient_when: "The project could not be verified, the read failed or the response omitted the field or returned an unknown value.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: RULES[7],
        resource_scope: "Default project permissions for ordinary organization members",
        how_to_fix: "In project access settings, grant the required individual or role access before changing the default to No access.",
        versions: &[RuleVersion {
            version: RULES[7].version,
            checks: "Reads project_access_level from access_control_defaults. Individual and role overrides are outside this check.",
            passes_when: "The default project access level is No access.",
            fails_when: "The default grants Member or Admin access.",
            insufficient_when: "The project could not be verified, the read failed or the response omitted the field or returned an unknown value.",
            ..RuleVersion::BASE
        }],
    },
];
pub const JUDGES: [Judge; COUNT] = [
    Judge {
        rule_id: RULES[0].id,
        rule_version: RULES[0].version,
        judge: judge::<0>,
    },
    Judge {
        rule_id: RULES[1].id,
        rule_version: RULES[1].version,
        judge: judge::<1>,
    },
    Judge {
        rule_id: RULES[2].id,
        rule_version: RULES[2].version,
        judge: judge::<2>,
    },
    Judge {
        rule_id: RULES[3].id,
        rule_version: RULES[3].version,
        judge: judge::<3>,
    },
    Judge {
        rule_id: RULES[4].id,
        rule_version: RULES[4].version,
        judge: judge::<4>,
    },
    Judge {
        rule_id: RULES[5].id,
        rule_version: RULES[5].version,
        judge: judge::<5>,
    },
    Judge {
        rule_id: RULES[6].id,
        rule_version: RULES[6].version,
        judge: judge::<6>,
    },
    Judge {
        rule_id: RULES[7].id,
        rule_version: RULES[7].version,
        judge: judge::<7>,
    },
];
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PosthogSourceError)]
pub enum SourceError {
    Unsupported,
    UnverifiedScope,
    /// The local auth token file on the server could not be read, is not a regular file, exceeds
    /// the bounded size limit, or holds no usable token. PostHog was not contacted.
    SecretUnreadable,
    /// The address leads to a private or reserved address. PostHog was not contacted.
    AddressRefused,
    /// PostHog rejected the auth token (HTTP 401). Distinct from a missing scope.
    Authentication,
    /// PostHog returned HTTP 403 because the key or caller lacks permission.
    PermissionDenied,
    /// PostHog returned HTTP 404: no organization has the configured ID, or the token cannot
    /// see it.
    NotFound,
    /// PostHog returned HTTP 429.
    RateLimited,
    /// A later page failed or pagination stalled without new members.
    PaginationGap,
    /// PostHog was unreachable, timed out, returned HTTP 5xx, or attempted a redirect.
    Unavailable,
    /// PostHog returned malformed JSON, an unexpected field type, or a resource without `id`.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Unsupported => CoverageReason::OutOfLicence,
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::UnverifiedScope
        | SourceError::SecretUnreadable
        | SourceError::AddressRefused
        | SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PosthogOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    pub id: String,
    pub label: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub facts: Vec<Fact>,
    pub error: Option<SourceError>,
}

impl Source {
    pub fn gap(error: SourceError) -> Self {
        Self {
            facts: vec![],
            error: Some(error),
        }
    }
    pub fn single(id: &str, label: &str, value: Option<bool>) -> Self {
        match value {
            Some(enabled) => Self {
                facts: vec![Fact {
                    id: id.into(),
                    label: label.into(),
                    enabled,
                }],
                error: None,
            },
            None => Self::gap(SourceError::InvalidResponse),
        }
    }
    fn coverage(&self) -> Coverage {
        if let Some(error) = self.error {
            Coverage::interrupted(!self.facts.is_empty(), coverage_reason(error))
        } else {
            Coverage::complete()
        }
    }
    fn failed(&self, i: usize) -> impl Iterator<Item = &Fact> {
        self.facts
            .iter()
            .filter(move |f| f.enabled == matches!(i, 2 | 5))
    }
    fn summary(&self, i: usize) -> Summary {
        Summary {
            version: RULES[i].version.into(),
            total: self.facts.len(),
            failed: self.failed(i).count(),
            gap: self.error.is_some(),
        }
    }
}

/// How many evaluated resources a result lists one by one, failing ones first; the summary counts
/// every one of them.
const LISTED_RESOURCES_MAX: usize = FAILING_RESOURCES_MAX;

/// What rule `i` read on one resource, in words: the setting's value or the member's state.
fn reading(i: usize, enabled: bool) -> &'static str {
    match (i, enabled) {
        (0, true) => "Two-factor authentication is on.",
        (0, false) => "Two-factor authentication is off.",
        (1, true) => "The organization requires two-factor authentication.",
        (1, false) => "The organization does not require two-factor authentication.",
        (2, true) => "Members can invite other people.",
        (2, false) => "Only administrators and owners can invite people.",
        (3, true) => "SSO enforcement names a provider.",
        (3, false) => "No SSO enforcement is set.",
        (4, true) => "Discard client IP data is on.",
        (4, false) => "Discard client IP data is off.",
        (5, true) => "Session recording is on.",
        (5, false) => "Session recording is off.",
        (6, true) => "A finite period deletes the project's events.",
        (6, false) => "No period deletes the project's events.",
        (7, true) => "Default project access is No access.",
        _ => "Default project access grants Member or Admin access.",
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    version: String,
    total: usize,
    failed: usize,
    gap: bool,
}
impl Summary {
    fn outcome(&self) -> Outcome {
        if self.failed > 0 {
            Outcome::Failed
        } else if self.total == 0 || self.gap {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        }
    }
}
fn judge<const I: usize>(input: &Judged<'_>) -> Option<ContractOutcome> {
    let s: Summary = serde_json::from_value(input.judged.clone()).ok()?;
    (input.settings.conforms(&[]) && s.version == RULES[I].version && s.failed <= s.total)
        .then(|| s.outcome().contract())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub target: String,
    pub observed_at: DateTime<Utc>,
    pub versions: [String; COUNT],
    pub sources: [Source; COUNT],
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PosthogAssessment)]
pub struct Assessment {
    pub rule_id: &'static str,
    pub check_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
}
impl Receipt {
    pub fn replay(&self) -> Option<[Outcome; COUNT]> {
        (self.versions == RULES.map(|r| r.version))
            .then(|| std::array::from_fn(|i| self.sources[i].summary(i).outcome()))
    }
    pub fn assessments(&self, ids: Vec<String>) -> Vec<Assessment> {
        let Some(outcomes) = self.replay() else {
            return vec![];
        };
        ids.into_iter()
            .zip(self.sources.iter())
            .enumerate()
            .map(|(i, (check_id, s))| {
                let coverage = s.coverage();
                Assessment {
                    rule_id: RULES[i].id,
                    check_id,
                    outcome: outcomes[i],
                    coverage: coverage.state(),
                    coverage_reasons: coverage.reasons().to_vec(),
                }
            })
            .collect()
    }
    pub fn overall_outcome(&self) -> Outcome {
        match self.replay() {
            Some(values) if values.contains(&Outcome::Failed) => Outcome::Failed,
            Some(values) if values.iter().all(|v| *v == Outcome::Passed) => Outcome::Passed,
            _ => Outcome::InsufficientEvidence,
        }
    }
    /// Why the run read PostHog only in part, from the first read that failed, in the order the
    /// run judges a degraded connection. Self-hosted domain enforcement is outside the API and
    /// does not degrade it.
    pub fn health_reason(&self) -> Option<&'static str> {
        let error = self
            .sources
            .iter()
            .filter_map(|source| source.error)
            .find(|error| *error != SourceError::Unsupported)?;
        Some(match error {
            SourceError::PermissionDenied => {
                "PostHog refused a read. Give the personal API key the read scopes listed under Access, for this organization and project."
            }
            SourceError::UnverifiedScope => {
                "The key's user is not an administrator or owner of this PostHog organization, so its members and project settings could not be read."
            }
            SourceError::NotFound => {
                "PostHog found no organization or project with these IDs for this key. Check the organization and project IDs."
            }
            SourceError::RateLimited => "PostHog limited the reads. The next run reads again.",
            SourceError::PaginationGap => {
                "PostHog's member list changed during the run. The next run reads again."
            }
            SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
                "PostHog answered in a form Open Compliance does not read."
            }
            SourceError::AddressRefused => {
                "The PostHog address leads to a private or reserved address, which is not allowed. Use an address that is reachable from the internet."
            }
            SourceError::SecretUnreadable
            | SourceError::Authentication
            | SourceError::Unavailable
            | SourceError::Unsupported => "PostHog did not answer every read.",
        })
    }
    pub fn permission(&self, name: &str) -> Option<bool> {
        let mut granted = None;
        for (rule, s) in RULES.iter().zip(&self.sources) {
            if rule.permissions.first() == Some(&name) {
                match s.error {
                    Some(SourceError::PermissionDenied) => return Some(false),
                    None => granted = Some(true),
                    _ => (),
                }
            }
        }
        granted
    }
    /// The result of rule `i`, its export kept within the portable size limit: as many resources
    /// as fit are listed one by one, and a last observation counts the rest.
    pub fn check(&self, workspace: &str, i: usize, started_at: DateTime<Utc>) -> CheckResult {
        let source = &self.sources[i];
        let rule = RULES[i];
        let summary = source.summary(i);
        let failed: Vec<FailingResource> = source
            .failed(i)
            .map(|f| FailingResource::new(&f.id, &f.label))
            .collect();
        let failed_labels: Vec<String> = failed.iter().map(|f| f.name.clone()).collect();
        let summary_observation = Observation {
            key: "resources".into(),
            label: rule.title.into(),
            detail: format!(
                "{} resources evaluated, {} failed. {}",
                summary.total,
                summary.failed,
                match source.error {
                    Some(SourceError::PermissionDenied) => "Access denied.",
                    Some(SourceError::PaginationGap) => "Listing incomplete.",
                    Some(SourceError::RateLimited) => "Rate limited.",
                    Some(SourceError::InvalidResponse) => "Required data missing or invalid.",
                    Some(SourceError::UnverifiedScope) =>
                        "Check account permissions and project ownership.",
                    Some(SourceError::Unsupported) =>
                        "Self-hosted domain enforcement is outside the API.",
                    Some(_) => "Source unavailable.",
                    None if summary.total == 0 => "No applicable resources.",
                    None => "",
                }
            ),
            source: CATALOG[i].versions[0].checks.into(),
            observed_at: self.observed_at,
        };
        // One observation per evaluated resource, failing ones first, so an owner sees whom to
        // fix and an auditor can sample the population.
        let failing = |fact: &Fact| fact.enabled == matches!(i, 2 | 5);
        let ordered: Vec<&Fact> = source
            .facts
            .iter()
            .filter(|f| failing(f))
            .chain(source.facts.iter().filter(|f| !failing(f)))
            .collect();
        let listed = |keep: usize| {
            let mut observations = vec![summary_observation.clone()];
            observations.extend(ordered.iter().take(keep).map(|fact| Observation {
                // Keys order the record: failing resources first.
                key: format!(
                    "{}-{}",
                    if failing(fact) { "failed" } else { "passed" },
                    fact.id
                ),
                label: fact.label.clone(),
                detail: format!(
                    "{} {}",
                    if failing(fact) { "Failed." } else { "Passed." },
                    reading(i, fact.enabled)
                ),
                source: CATALOG[i].versions[0].checks.into(),
                observed_at: self.observed_at,
            }));
            if ordered.len() > keep {
                observations.push(Observation {
                    key: "resources-not-listed".into(),
                    label: "Not listed".into(),
                    detail: format!(
                        "Resources counted above and not listed here: {}.",
                        ordered.len() - keep
                    ),
                    source: CATALOG[i].versions[0].checks.into(),
                    observed_at: self.observed_at,
                });
            }
            observations
        };
        let unit = if i == 0 {
            FindingUnit::Administrator
        } else {
            FindingUnit::Resource
        };
        let total = summary.total;
        let judged = serde_json::to_value(&summary).unwrap_or_default();
        let outcome = summary.outcome().contract();
        let fitted =
            portable::fit_check(workspace, ordered.len().min(LISTED_RESOURCES_MAX), |keep| {
                CheckResult::new(
                    Collection {
                        rule,
                        target: Target {
                            id: self.target.clone(),
                            name: format!("PostHog {}", self.target),
                        },
                        run: CollectionRun {
                            requested_scope: vec![rule.id.into()],
                            window_from: None,
                            as_of: self.observed_at,
                            collector_version: "posthog-collector@1",
                            started_at,
                            finished_at: self.observed_at,
                        },
                        coverage: source.coverage(),
                    },
                    outcome,
                    listed(keep),
                    rule.statement.to_owned(),
                )
                .with_judged(judged.clone())
                .with_finding(CheckFinding::new(unit, total, &failed_labels))
                .with_failing_resources(Some(failed.clone()))
            });
        portable::without_unfit_resources(workspace, fitted)
    }
}
