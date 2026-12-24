//! A receipt contains only projected observations. Portable replay needs just the worst
//! value, the completeness of the source and the original operator settings.
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub const RULES: [RuleIdentity; 5] = [
    RuleIdentity {
        id: "oci.user-mfa",
        version: "oci.user-mfa@1",
        provider: Provider::Oci,
        permissions: &["read users"],
        check_prefix: "oci-user-mfa",
        record_addressed: true,
        title: "OCI IAM user MFA",
        statement: "Active IAM users returned by ListUsers: isMfaActivated is true for every active user.",
    },
    RuleIdentity {
        id: "oci.api-key-age",
        version: "oci.api-key-age@1",
        provider: Provider::Oci,
        permissions: &["read users"],
        check_prefix: "oci-api-key-age",
        record_addressed: true,
        title: "OCI API key age",
        statement: "Active signing keys returned by ListApiKeys for IAM users: every key is within the configured maximum age.",
    },
    RuleIdentity {
        id: "oci.private-buckets",
        version: "oci.private-buckets@1",
        provider: Provider::Oci,
        permissions: &["inspect compartments", "read buckets"],
        check_prefix: "oci-private-buckets",
        record_addressed: true,
        title: "OCI Private buckets",
        statement: "Buckets in the root and all active compartments of the selected region: GetBucket reports NoPublicAccess for every bucket.",
    },
    RuleIdentity {
        id: "oci.audit-retention",
        version: "oci.audit-retention@1",
        provider: Provider::Oci,
        permissions: &["GetConfiguration (Audit)"],
        check_prefix: "oci-audit-retention",
        record_addressed: true,
        title: "OCI Audit retention",
        statement: "Tenancy Audit configuration: retentionPeriodDays meets the configured minimum.",
    },
    RuleIdentity {
        id: "oci.cloud-guard",
        version: "oci.cloud-guard@1",
        provider: Provider::Oci,
        permissions: &["read cloud-guard-config"],
        check_prefix: "oci-cloud-guard",
        record_addressed: true,
        title: "OCI Cloud Guard status",
        statement: "Tenancy Cloud Guard configuration: Cloud Guard reports ENABLED.",
    },
];
pub const CATALOG: [CatalogRule; 5] = [
    CatalogRule {
        rule: RULES[0],
        resource_scope: "Active IAM users returned by ListUsers.",
        how_to_fix: "Enroll the listed users in MFA.",
        versions: &[RuleVersion {
            version: RULES[0].version,
            checks: "Active IAM users returned by ListUsers.",
            passes_when: "The read is complete and isMfaActivated is true for every active user.",
            fails_when: "The read shows that a user has MFA turned off.",
            insufficient_when: "No active users are observed, isMfaActivated is missing or the user listing is incomplete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[1],
        resource_scope: "Active signing keys returned by ListApiKeys for IAM users.",
        how_to_fix: "Replace old signing keys and remove them after updating their clients.",
        versions: &[RuleVersion {
            version: RULES[1].version,
            checks: "Active signing keys returned by ListApiKeys for IAM users.",
            passes_when: "The read is complete and every key is within the configured maximum age.",
            fails_when: "The read shows that a key is older than the maximum.",
            insufficient_when: "The maximum age is unset, there are no active keys, a creation time is invalid or the listing is incomplete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[2],
        resource_scope: "Buckets in the root and all active compartments of the selected region.",
        how_to_fix: "Change the listed buckets to private visibility.",
        versions: &[RuleVersion {
            version: RULES[2].version,
            checks: "Buckets in the root and all active compartments of the selected region.",
            passes_when: "The read is complete and GetBucket reports NoPublicAccess for every bucket. Not applicable when a complete read finds no bucket (earlier releases recorded this as insufficient evidence).",
            fails_when: "The read shows that a bucket allows ObjectRead or ObjectReadWithoutList.",
            insufficient_when: "The compartment or bucket listing is incomplete or a visibility read fails.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[3],
        resource_scope: "Tenancy Audit configuration.",
        how_to_fix: "Oracle fixes native retention at 365 days. Archive logs separately for longer requirements and review the native retention requirement.",
        versions: &[RuleVersion {
            version: RULES[3].version,
            checks: "Tenancy Audit configuration.",
            passes_when: "The read is complete and retentionPeriodDays meets the configured minimum.",
            fails_when: "The read shows that retention is shorter than the minimum.",
            insufficient_when: "The minimum is unset, the configuration cannot be read or retentionPeriodDays is missing.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[4],
        resource_scope: "Tenancy Cloud Guard configuration.",
        how_to_fix: "Enable Cloud Guard for the tenancy.",
        versions: &[RuleVersion {
            version: RULES[4].version,
            checks: "Tenancy Cloud Guard configuration.",
            passes_when: "The read is complete and Cloud Guard reports ENABLED.",
            fails_when: "The read shows that Cloud Guard reports DISABLED.",
            insufficient_when: "The configuration is unavailable or the status is unknown.",
            ..RuleVersion::BASE
        }],
    },
];
pub const JUDGES: [Judge; 5] = [
    Judge {
        rule_id: RULES[0].id,
        rule_version: RULES[0].version,
        judge: |input| judge(0, input),
    },
    Judge {
        rule_id: RULES[1].id,
        rule_version: RULES[1].version,
        judge: |input| judge(1, input),
    },
    Judge {
        rule_id: RULES[2].id,
        rule_version: RULES[2].version,
        judge: |input| judge(2, input),
    },
    Judge {
        rule_id: RULES[3].id,
        rule_version: RULES[3].version,
        judge: |input| judge(3, input),
    },
    Judge {
        rule_id: RULES[4].id,
        rule_version: RULES[4].version,
        judge: |input| judge(4, input),
    },
];
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OciOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
            Self::NotApplicable => ContractOutcome::NotApplicable,
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

const fn days(key: &'static str, label: &'static str, description: &'static str) -> Parameter {
    Parameter {
        key,
        label,
        description,
        kind: Kind::Days,
        default: None,
        valid_name: test_settings::valid_positive_days,
        name_hint: "positive days",
        ignore_case: false,
    }
}
pub const PARAMETERS: [RuleParameters; 2] = [
    RuleParameters {
        rule_id: RULES[1].id,
        parameters: &[days(
            "max_key_age_days",
            "Maximum key age (days)",
            "Rotate signing keys older than this limit.",
        )],
    },
    RuleParameters {
        rule_id: RULES[3].id,
        parameters: &[days(
            "min_retention_days",
            "Minimum retention (days)",
            "Minimum native Audit retention required by the workspace.",
        )],
    },
];
fn parameters(i: usize) -> &'static [Parameter] {
    PARAMETERS
        .iter()
        .find(|p| p.rule_id == RULES[i].id)
        .map_or(&[], |p| p.parameters)
}
pub(super) async fn settings(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<Vec<Settings>, sqlx::Error> {
    let mut values = Vec::new();
    for (i, rule) in RULES.iter().enumerate() {
        values.push(
            test_settings::resolve(
                connection,
                workspace,
                &RuleParameters {
                    rule_id: rule.id,
                    parameters: parameters(i),
                },
            )
            .await?,
        );
    }
    Ok(values)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Fact {
    pub id: String,
    pub name: String,
    /// One for affirmative flags, zero for negative flags, otherwise days.
    pub value: u64,
}
#[derive(Default, Debug, Serialize, Deserialize)]
pub(super) struct Source {
    pub facts: Vec<Fact>,
    pub gap: Option<CoverageReason>,
}
#[derive(Serialize, Deserialize)]
pub struct Receipt {
    pub(super) target: String,
    pub(super) observed_at: DateTime<Utc>,
    pub(super) sources: [Source; 5],
    pub(super) limits: [Option<u16>; 5],
}
#[derive(Serialize, ToSchema)]
#[schema(as = OciAssessment)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub rule_id: String,
    pub check_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
}
/// The position of the private buckets rule in [`RULES`].
const BUCKETS: usize = 2;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    worst: Option<u64>,
    gap: Option<CoverageReason>,
    /// A complete read found no bucket. Checks recorded before this field existed leave it out
    /// and keep their insufficient evidence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_buckets: bool,
}
fn limit(i: usize, settings: &Settings) -> Option<u16> {
    parameters(i)
        .first()
        .and_then(|p| settings.days(p.key))
        .filter(|n| *n > 0)
}
fn fails(i: usize, value: u64, limit: Option<u16>) -> bool {
    match i {
        1 => limit.is_some_and(|n| value > u64::from(n)),
        3 => limit.is_some_and(|n| value < u64::from(n)),
        _ => value == 0,
    }
}
impl Summary {
    fn outcome(&self, i: usize, bound: Option<u16>) -> Outcome {
        match self.worst {
            Some(n) if fails(i, n, bound) => Outcome::Failed,
            Some(_) if self.gap.is_none() && (parameters(i).is_empty() || bound.is_some()) => {
                Outcome::Passed
            }
            None if self.no_buckets => Outcome::NotApplicable,
            _ => Outcome::InsufficientEvidence,
        }
    }
}
fn judge(i: usize, input: &Judged<'_>) -> Option<ContractOutcome> {
    if !input.settings.conforms(parameters(i)) {
        return None;
    }
    let summary: Summary = serde_json::from_value(input.judged.clone()).ok()?;
    if parameters(i).is_empty() && summary.worst.is_some_and(|v| v > 1) {
        return None;
    }
    if summary.no_buckets && (i != BUCKETS || summary.worst.is_some() || summary.gap.is_some()) {
        return None;
    }
    Some(summary.outcome(i, limit(i, &input.settings)).contract())
}
impl Receipt {
    pub(super) fn new(target: String, sources: [Source; 5], settings: &[Settings]) -> Self {
        Self {
            target,
            observed_at: Utc::now(),
            sources,
            limits: std::array::from_fn(|i| limit(i, &settings[i])),
        }
    }
    fn summary(&self, i: usize) -> Summary {
        let source = &self.sources[i];
        let values = source.facts.iter().map(|f| f.value);
        Summary {
            worst: if i == 1 { values.max() } else { values.min() },
            gap: source.gap,
            no_buckets: i == BUCKETS && source.facts.is_empty() && source.gap.is_none(),
        }
    }
    fn coverage(&self, i: usize) -> Coverage {
        let source = &self.sources[i];
        let seen = !source.facts.is_empty();
        let mut c = source
            .gap
            .map_or_else(Coverage::complete, |gap| Coverage::interrupted(seen, gap));
        if !parameters(i).is_empty() && self.limits[i].is_none() {
            c = c.and(seen, CoverageReason::SettingNotSet);
        }
        c
    }
    pub(super) fn assessment(&self, i: usize, check_id: String) -> Assessment {
        let c = self.coverage(i);
        Assessment {
            check_id,
            rule_id: RULES[i].id.into(),
            outcome: self.summary(i).outcome(i, self.limits[i]),
            coverage: c.state(),
            coverage_reasons: c.reasons().to_vec(),
            missing_parameters: self.missing(i),
        }
    }
    fn missing(&self, i: usize) -> Vec<String> {
        parameters(i)
            .iter()
            .filter(|_| self.limits[i].is_none())
            .map(|p| p.key.to_owned())
            .collect()
    }
    pub fn overall_outcome(&self) -> Outcome {
        let mut overall = Outcome::Passed;
        for i in 0..RULES.len() {
            match self.summary(i).outcome(i, self.limits[i]) {
                Outcome::Failed => return Outcome::Failed,
                Outcome::InsufficientEvidence => overall = Outcome::InsufficientEvidence,
                Outcome::Passed | Outcome::NotApplicable => (),
            }
        }
        overall
    }
    pub(super) fn check(
        &self,
        i: usize,
        workspace: &str,
        settings: &Settings,
        started_at: DateTime<Utc>,
    ) -> CheckResult {
        let rule = RULES[i];
        let summary = self.summary(i);
        let coverage = self.coverage(i);
        let mut facts: Vec<_> = self.sources[i].facts.iter().collect();
        let failed = |f: &&Fact| fails(i, f.value, self.limits[i]);
        facts.sort_by_key(|f| !failed(f));
        let resources = facts
            .iter()
            .copied()
            .filter(failed)
            .map(|f| FailingResource::new(&f.id, &f.name))
            .collect();
        let result = portable::fit_check(workspace, facts.len(), |n| {
            let mut observations = vec![Observation {
                key: "scope".into(),
                label: rule.title.into(),
                detail: format!("{} resources observed. {}", facts.len(), rule.statement),
                source: "Oracle Cloud Infrastructure".into(),
                observed_at: self.observed_at,
            }];
            observations.extend(facts[..n].iter().enumerate().map(|(index, f)| Observation {
                key: format!("resource-{index}"),
                label: f.name.clone(),
                detail: match i {
                    1 | 3 => format!("{} days", f.value),
                    _ => format!(
                        "{}: {}",
                        ["MFA active", "", "Private", "", "Cloud Guard enabled"][i],
                        f.value == 1
                    ),
                },
                source: f.id.clone(),
                observed_at: self.observed_at,
            }));
            CheckResult::new(
                Collection {
                    rule,
                    target: Target {
                        id: self.target.clone(),
                        name: format!("OCI {}", self.target),
                    },
                    run: CollectionRun {
                        requested_scope: vec![rule.id.into()],
                        window_from: None,
                        as_of: self.observed_at,
                        collector_version: "oci-collector@1",
                        started_at,
                        finished_at: self.observed_at,
                    },
                    coverage: self.coverage(i),
                },
                summary.outcome(i, self.limits[i]).contract(),
                observations,
                format!("{} in {}.", rule.title, self.target),
            )
            .with_settings(settings.clone())
            .with_judged(serde_json::to_value(&summary).unwrap_or_default())
            .with_blocking_settings(self.missing(i))
        });
        if coverage.state() == CoverageState::Complete {
            portable::without_unfit_resources(
                workspace,
                result.with_failing_resources(Some(resources)),
            )
        } else {
            result
        }
    }
}
