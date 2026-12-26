//! Only normalized resource identifiers and policy facts enter receipts.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
    FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
    catalog::{CatalogRule, RuleVersion},
    portable::{self, Judge, Judged},
    rebuilt_coverage,
};
pub const RULES: [RuleIdentity; 5] = [
    RuleIdentity {
        id: "kubernetes.cluster-admin-bindings",
        version: "kubernetes.cluster-admin-bindings@1",
        provider: Provider::Kubernetes,
        permissions: &["list clusterrolebindings.rbac.authorization.k8s.io"],
        check_prefix: "kubernetes-cluster-admin-bindings",
        record_addressed: true,
        title: "Kubernetes cluster-admin bindings",
        statement: "The complete list contains no binding to the cluster-admin ClusterRole.",
    },
    RuleIdentity {
        id: "kubernetes.network-policies",
        version: "kubernetes.network-policies@1",
        provider: Provider::Kubernetes,
        permissions: &["list namespaces", "list networkpolicies.networking.k8s.io"],
        check_prefix: "kubernetes-network-policies",
        record_addressed: true,
        title: "Kubernetes namespace network policies",
        statement: "Both lists are complete and each namespace contains a NetworkPolicy.",
    },
    RuleIdentity {
        id: "kubernetes.privileged-pods",
        version: "kubernetes.privileged-pods@1",
        provider: Provider::Kubernetes,
        permissions: &["list pods"],
        check_prefix: "kubernetes-privileged-pods",
        record_addressed: true,
        title: "Kubernetes privileged containers",
        statement: "The complete list contains pods and none sets securityContext.privileged to true.",
    },
    RuleIdentity {
        id: "kubernetes.pod-security",
        version: "kubernetes.pod-security@1",
        provider: Provider::Kubernetes,
        permissions: &["list namespaces"],
        check_prefix: "kubernetes-pod-security",
        record_addressed: true,
        title: "Kubernetes Pod Security enforcement labels",
        statement: "Every namespace explicitly selects baseline or restricted.",
    },
    RuleIdentity {
        id: "kubernetes.secrets-encryption",
        version: "kubernetes.secrets-encryption@1",
        provider: Provider::Kubernetes,
        // The namespace list defines the scope. No Secret read can prove encryption.
        permissions: &["list namespaces"],
        check_prefix: "kubernetes-secrets-encryption",
        record_addressed: true,
        title: "Kubernetes Secrets encryption at rest",
        statement: "Only direct storage evidence could establish encryption. This API cannot return a pass.",
    },
];
pub const CATALOG: [CatalogRule; 5] = [
    CatalogRule {
        rule: RULES[0],
        resource_scope: "ClusterRoleBindings referencing cluster-admin",
        how_to_fix: "Review each named binding with the cluster administrator. Replace unnecessary grants with scoped roles. Preserve required bootstrap access.",
        versions: &[RuleVersion {
            version: RULES[0].version,
            checks: "ClusterRoleBindings referencing cluster-admin",
            passes_when: "The complete list contains no binding to the cluster-admin ClusterRole.",
            fails_when: "A binding references cluster-admin, including a default binding.",
            insufficient_when: "The binding listing is incomplete, denied or malformed, with no confirmed failure.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[1],
        resource_scope: "NetworkPolicy presence in every namespace, without evaluating traffic or CNI enforcement",
        how_to_fix: "Define and test a NetworkPolicy for the workloads in each named namespace.",
        versions: &[RuleVersion {
            version: RULES[1].version,
            checks: "NetworkPolicy presence in every namespace, without evaluating traffic or CNI enforcement",
            passes_when: "Both lists are complete and each namespace contains a NetworkPolicy.",
            fails_when: "A namespace has no NetworkPolicy in the complete policy list.",
            insufficient_when: "The namespace or policy listing is incomplete, denied or malformed, or the resource scope is empty, with no confirmed failure.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[2],
        resource_scope: "Regular, init and ephemeral containers across namespaces",
        how_to_fix: "Remove privileged mode from the workload template and replace the affected pods.",
        versions: &[RuleVersion {
            version: RULES[2].version,
            checks: "Regular, init and ephemeral containers across namespaces",
            passes_when: "The complete list contains pods and none sets securityContext.privileged to true.",
            fails_when: "Any container explicitly requests privileged mode.",
            insufficient_when: "The pod listing is incomplete, denied or malformed, or the resource scope is empty, with no confirmed failure.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[3],
        resource_scope: "Explicit pod-security.kubernetes.io/enforce labels, independent of admission configuration",
        how_to_fix: "Test workloads in audit mode before setting the enforce label to baseline or restricted.",
        versions: &[RuleVersion {
            version: RULES[3].version,
            checks: "Explicit pod-security.kubernetes.io/enforce labels, independent of admission configuration",
            passes_when: "Every namespace explicitly selects baseline or restricted.",
            fails_when: "A namespace lacks this label or selects another value.",
            insufficient_when: "The namespace listing is incomplete, denied or malformed, or the resource scope is empty, with no confirmed failure.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[4],
        resource_scope: "Storage encryption for Secrets in the listed namespaces",
        how_to_fix: "Ask the control plane administrator to verify the encryption configuration and stored records outside this connector.",
        versions: &[RuleVersion {
            version: RULES[4].version,
            checks: "Storage encryption for Secrets in the listed namespaces",
            passes_when: "Only direct storage evidence could establish encryption. This API cannot return a pass.",
            fails_when: "Only direct storage evidence could establish plaintext storage.",
            insufficient_when: "Always. The API server returns decrypted objects and does not report how Secrets are stored.",
            ..RuleVersion::BASE
        }],
    },
];
pub const JUDGES: [Judge; 5] = [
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
];
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KubernetesSourceError)]
pub enum SourceError {
    SecretUnreadable,
    /// The API address leads to this server itself, a link-local or a cloud platform address.
    AddressRefused,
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
        | SourceError::AddressRefused
        | SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KubernetesOutcome)]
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
pub struct Inputs {
    pub target: String,
    pub observed_at: DateTime<Utc>,
    pub bindings: BTreeMap<String, bool>,
    pub namespaces: BTreeMap<String, bool>,
    /// The UID of each namespace, for the asset inventory. No test reads it, so no receipt keeps it.
    #[serde(skip)]
    pub(super) namespace_uids: BTreeMap<String, String>,
    pub policies: BTreeSet<String>,
    pub pods: BTreeMap<String, bool>,
    pub errors: [Option<SourceError>; 4],
}
impl Inputs {
    pub fn new(target: String, observed_at: DateTime<Utc>) -> Self {
        Self {
            target,
            observed_at,
            bindings: BTreeMap::new(),
            namespaces: BTreeMap::new(),
            namespace_uids: BTreeMap::new(),
            policies: BTreeSet::new(),
            pods: BTreeMap::new(),
            errors: [Some(SourceError::Unavailable); 4],
        }
    }
}
pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.errors.iter().flatten().copied().next()
}
pub(crate) fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::Authentication => "Kubernetes rejected the ServiceAccount token.",
        SourceError::PermissionDenied => {
            "Kubernetes denied a list request. Check the permissions below."
        }
        SourceError::SecretUnreadable => "Check the ServiceAccount token and CA files.",
        SourceError::AddressRefused => {
            "The Kubernetes API address leads to this server itself, a link-local or a cloud platform address, which is not allowed."
        }
        _ => "A Kubernetes resource list could not be read completely.",
    }
    .to_owned()
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = KubernetesAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub examined: u32,
    pub failing: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    examined: u32,
    failing: u32,
}
impl Counts {
    fn outcome(&self, index: usize) -> Outcome {
        if index == 4 {
            Outcome::InsufficientEvidence
        } else if self.failing > 0 {
            Outcome::Failed
        } else if index != 0 && self.examined == 0 {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        }
    }
}
fn judge<const I: usize>(judged: &Judged<'_>) -> Option<ContractOutcome> {
    let counts: Counts = serde_json::from_value(judged.judged.clone()).ok()?;
    (judged.settings.conforms(&[])
        && counts.failing <= counts.examined
        && (I != 4 || counts.failing == 0))
        .then(|| counts.outcome(I).contract())
}

fn assess(inputs: &Inputs, i: usize) -> Assessment {
    let (resources, sources): (&BTreeMap<String, bool>, &[usize]) = match i {
        0 => (&inputs.bindings, &[0]),
        1 => (&inputs.namespaces, &[1, 2]),
        2 => (&inputs.pods, &[3]),
        3 => (&inputs.namespaces, &[1]),
        _ => {
            return Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: CoverageState::Unknown,
                coverage_reasons: vec![CoverageReason::SourceUnavailable],
                examined: inputs.namespaces.len() as u32,
                failing: vec![],
            };
        }
    };
    let mut coverage = Coverage::complete();
    for source in sources {
        if let Some(error) = inputs.errors[*source] {
            coverage = coverage.and(!resources.is_empty(), coverage_reason(error));
        }
    }
    let failing: Vec<_> = resources
        .iter()
        .filter(|(name, flag)| match i {
            1 => inputs.errors[2].is_none() && !inputs.policies.contains(*name),
            _ => **flag,
        })
        .map(|(name, _)| name.clone())
        .collect();
    let examined = resources.len() as u32;
    let outcome = Counts {
        examined,
        failing: failing.len() as u32,
    }
    .outcome(i);
    Assessment {
        outcome: if coverage.state() != CoverageState::Complete && outcome == Outcome::Passed {
            Outcome::InsufficientEvidence
        } else {
            outcome
        },
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        examined,
        failing,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub versions: [String; 5],
    pub inputs: Inputs,
    pub assessments: [Assessment; 5],
}
impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessments = std::array::from_fn(|i| assess(&inputs, i));
        Self {
            versions: RULES.map(|r| r.version.to_owned()),
            inputs,
            assessments,
        }
    }
    pub fn replay(&self) -> Option<[Assessment; 5]> {
        (self.versions == RULES.map(|r| r.version))
            .then(|| std::array::from_fn(|i| assess(&self.inputs, i)))
    }
    pub fn overall_outcome(&self) -> Outcome {
        if self
            .assessments
            .iter()
            .any(|a| a.outcome == Outcome::Failed)
        {
            Outcome::Failed
        } else {
            Outcome::InsufficientEvidence
        }
    }
    pub fn check(&self, workspace: &str, i: usize, started_at: DateTime<Utc>) -> CheckResult {
        let rule = RULES[i];
        let a = &self.assessments[i];
        let finished_at = self.inputs.observed_at;
        let counts = Counts {
            examined: a.examined,
            failing: a.failing.len() as u32,
        };
        let detail = if i == 4 {
            CATALOG[i].versions[0].insufficient_when.to_owned()
        } else {
            format!("{} examined, {} flagged.", a.examined, a.failing.len())
        };
        let result = portable::fit_check(workspace, a.failing.len(), |keep| {
            let mut observations = vec![Observation {
                key: "scope".into(),
                label: rule.title.into(),
                detail: detail.clone(),
                source: "Kubernetes API".into(),
                observed_at: finished_at,
            }];
            observations.extend(a.failing.iter().take(keep).enumerate().map(|(n, name)| {
                Observation {
                    key: format!("resource-{n}"),
                    label: name.clone(),
                    detail: CATALOG[i].versions[0].fails_when.into(),
                    source: "Kubernetes API".into(),
                    observed_at: finished_at,
                }
            }));
            CheckResult::new(
                Collection {
                    rule,
                    target: Target {
                        id: self.inputs.target.clone(),
                        name: format!("Kubernetes {}", self.inputs.target),
                    },
                    run: CollectionRun {
                        requested_scope: vec![CATALOG[i].resource_scope.into()],
                        window_from: None,
                        as_of: finished_at,
                        collector_version: "kubernetes-collector@1",
                        started_at,
                        finished_at,
                    },
                    coverage: rebuilt_coverage(a.coverage, &a.coverage_reasons),
                },
                counts.outcome(i).contract(),
                observations,
                detail.clone(),
            )
            .with_judged(serde_json::to_value(&counts).unwrap_or_default())
        });
        portable::without_unfit_resources(
            workspace,
            result.with_failing_resources(Some(
                a.failing
                    .iter()
                    .map(|s| FailingResource::new(s, s))
                    .collect(),
            )),
        )
    }
}
