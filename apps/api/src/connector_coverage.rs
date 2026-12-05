//! What each connector the release supports would test, and what that covers in the frameworks
//! a workspace has active.
//!
//! The list is built from the shipped test catalog, so a connector that merges with its rules
//! appears here without a change to this module. Requirement codes come through the starter
//! control library, the same source the catalog reads. A connector's state comes from the
//! health the connector inventory records, and a test counts as coverage only when its connector
//! is set up and not failing and the test's own latest result read its whole scope.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use crate::{
    access::Member,
    connector_contract::{CoverageReason, Provider, health::HealthState},
    control_register::starter_controls::library::Library,
    framework_packs::Origin,
    test_catalog::{
        CatalogRule, LibraryRule, requirement_names,
        view::{IntendedControl, StarterControl},
    },
};

pub(crate) mod routes;
mod store;

#[cfg(test)]
mod tests;

/// Where a connector stands for the workspace. A connector that is not set up, has never run or is
/// failing has no test that counts as coverage; a degraded one still counts each test whose own
/// latest result read its whole scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorCoverageViewState)]
pub(crate) enum ConnectorState {
    /// The connector is not configured for the workspace, or an operator disconnected it.
    NotSetUp,
    /// The connector is set up and none of its tests has completed a run yet.
    NeverRun,
    /// Set up, not failing, and at least one test has completed a run.
    Healthy,
    /// The source limited requests or a run read only part of its scope.
    Degraded,
    /// Access was refused, the credential is invalid or the source is unreachable.
    Failing,
}

impl ConnectorState {
    pub(crate) fn of(health: HealthState, completed_a_run: bool) -> Self {
        match health {
            HealthState::NotConfigured => Self::NotSetUp,
            HealthState::Revoked => Self::Failing,
            HealthState::Degraded => Self::Degraded,
            HealthState::Configured | HealthState::Verified if completed_a_run => Self::Healthy,
            HealthState::Configured | HealthState::Verified => Self::NeverRun,
        }
    }

    /// Whether a test of a connector in this state counts once its latest result read its whole
    /// scope. A degraded connector still asks for attention; it only stops counting what it did
    /// not read.
    fn counts(self) -> bool {
        matches!(self, Self::Healthy | Self::Degraded)
    }
}

/// A requirement of an active framework a test can provide evidence for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCoverageViewRequirement)]
pub(crate) struct Requirement {
    framework: String,
    framework_name: String,
    edition: String,
    identifier: String,
    title: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCoverageViewTest)]
pub(crate) struct Test {
    rule_id: &'static str,
    title: &'static str,
    /// What the version this release runs checks, in plain language.
    checks: &'static str,
    /// The newest run of this test that read its whole scope, in any scope.
    #[schema(required = true)]
    last_complete_run_at: Option<DateTime<Utc>>,
    /// Whether the test counts as coverage now: its connector is set up and not failing, and the
    /// test's latest result read its whole scope.
    covers: bool,
    /// Why the test's latest result read only part of its scope: the reasons the connector
    /// recorded. Empty when some scope was read whole, or when no reason was recorded.
    partial_reasons: Vec<CoverageReason>,
    /// The GitHub schedule's own reason for a partial run, when it recorded one.
    #[schema(required = true)]
    partial_run_reason: Option<String>,
    /// The requirements of the active frameworks the test provides evidence for.
    requirements: Vec<Requirement>,
    /// The workspace's controls whose current revision names the test.
    intended_controls: Vec<IntendedControl>,
    /// Starter controls that name the test and that the workspace has not adopted.
    starter_controls: Vec<StarterControl>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCoverageViewConnector)]
pub(crate) struct Connector {
    provider: Provider,
    state: ConnectorState,
    /// The newest complete run of any of the connector's tests.
    #[schema(required = true)]
    last_complete_run_at: Option<DateTime<Utc>>,
    tests: Vec<Test>,
    /// Requirements of the active frameworks that only this connector's tests would cover: they
    /// stay manual evidence if the connector is never connected.
    manual_without: Vec<Requirement>,
}

/// Counts for one active framework, over its requirements that controls can map to.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCoverageViewFramework)]
pub(crate) struct Framework {
    origin: Origin,
    framework: String,
    edition: String,
    name: String,
    requirement_count: i64,
    /// Requirements with at least one intended automated test.
    with_test: i64,
    /// Requirements with no intended automated test, so with manual evidence only.
    manual_only: i64,
    /// Requirements covered by a test whose connector is set up and not failing and whose latest
    /// result read its whole scope.
    covered: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCoverageView)]
pub(crate) struct Coverage {
    pub(crate) access: Member,
    /// The workspace's active frameworks, in the order they were recorded.
    frameworks: Vec<Framework>,
    /// Every connector the release supports, in catalog order.
    connectors: Vec<Connector>,
}

/// What the test catalog recorded for one rule in the workspace.
#[derive(Clone, Debug)]
pub(crate) struct Progress {
    pub(crate) rule_id: &'static str,
    pub(crate) provider: Provider,
    pub(crate) health: HealthState,
    pub(crate) last_complete_run_at: Option<DateTime<Utc>>,
    /// Whether the latest result of at least one scope of the rule read its whole scope.
    pub(crate) read_whole_scope: bool,
    /// When no scope was read whole: the reasons the scopes' latest results record.
    pub(crate) partial_reasons: Vec<CoverageReason>,
    /// When no scope was read whole: the first reason the GitHub schedule recorded.
    pub(crate) partial_run_reason: Option<String>,
}

/// An active framework of the workspace and the shipped requirement codes its counts read.
pub(crate) struct ActivePack {
    pub(crate) id: i64,
    pub(crate) origin: Origin,
    pub(crate) framework: String,
    pub(crate) edition: String,
    pub(crate) name: String,
}

impl ActivePack {
    fn names(&self, framework: &str, edition: &str) -> bool {
        self.origin == Origin::Shipped && self.framework == framework && self.edition == edition
    }
}

/// The controls the workspace has, and the starter controls it could adopt, for each rule.
#[derive(Default)]
pub(crate) struct RuleControls {
    pub(crate) intended: Vec<IntendedControl>,
    pub(crate) starter: Vec<StarterControl>,
}

type Code = (String, String, String);

/// The requirements of the active shipped frameworks a rule is mapped to, in the library's order.
fn supported(rule: &CatalogRule, library: &Library, packs: &[ActivePack]) -> Vec<Requirement> {
    rule.requirements(library)
        .iter()
        .filter(|requirement| {
            packs
                .iter()
                .any(|pack| pack.names(requirement.framework, requirement.edition))
        })
        .filter_map(|requirement| {
            let (framework_name, title) = requirement_names(requirement)?;
            Some(Requirement {
                framework: requirement.framework.to_owned(),
                framework_name: framework_name.to_owned(),
                edition: requirement.edition.to_owned(),
                identifier: requirement.identifier.to_owned(),
                title: title.to_owned(),
            })
        })
        .collect()
}

fn code(requirement: &Requirement) -> Code {
    (
        requirement.framework.clone(),
        requirement.edition.clone(),
        requirement.identifier.clone(),
    )
}

/// The requirement codes of one active shipped framework, as the counts read them.
#[derive(Default)]
pub(crate) struct PackCodes {
    pub(crate) with_test: Vec<String>,
    pub(crate) covered: Vec<String>,
}

/// The identifiers among `codes` that belong to the shipped framework `pack` names.
fn identifiers<'a>(pack: &ActivePack, codes: impl Iterator<Item = &'a Code>) -> Vec<String> {
    codes
        .filter(|(framework, edition, _)| pack.names(framework, edition))
        .map(|(_, _, identifier)| identifier.clone())
        .collect()
}

pub(crate) struct Assembled {
    pub(crate) connectors: Vec<Connector>,
    /// One entry per active pack, in the order given.
    pub(crate) codes: Vec<PackCodes>,
}

/// Builds the connector list and the requirement codes behind the framework counts from the
/// catalog, the library, what each rule has done in the workspace and its active frameworks.
pub(crate) fn assemble(
    rules: &[CatalogRule],
    library: &Library,
    packs: &[ActivePack],
    progress: &[Progress],
    mut controls: BTreeMap<&'static str, RuleControls>,
) -> Assembled {
    let mut providers: Vec<Provider> = Vec::new();
    for rule in rules {
        if !providers.contains(&rule.rule.provider) {
            providers.push(rule.rule.provider);
        }
    }
    let progress_of = |rule_id: &str| progress.iter().find(|item| item.rule_id == rule_id);
    let state_of = |provider: Provider| {
        let of_provider = || progress.iter().filter(|item| item.provider == provider);
        let health = of_provider()
            .map(|item| item.health)
            .next()
            .unwrap_or(HealthState::NotConfigured);
        ConnectorState::of(
            health,
            of_provider().any(|item| item.last_complete_run_at.is_some()),
        )
    };

    let mut providers_of_code: BTreeMap<Code, BTreeSet<usize>> = BTreeMap::new();
    let mut covered: BTreeSet<Code> = BTreeSet::new();
    let mut connectors = Vec::with_capacity(providers.len());
    let mut supports: Vec<Vec<Requirement>> = Vec::new();
    for (index, provider) in providers.iter().enumerate() {
        let state = state_of(*provider);
        let mut tests = Vec::new();
        let mut connector_supports = Vec::new();
        for rule in rules.iter().filter(|rule| rule.rule.provider == *provider) {
            let last_complete_run_at =
                progress_of(rule.rule.id).and_then(|item| item.last_complete_run_at);
            let read_whole_scope =
                progress_of(rule.rule.id).is_some_and(|item| item.read_whole_scope);
            let covers = state.counts() && read_whole_scope;
            let requirements = supported(rule, library, packs);
            for requirement in &requirements {
                providers_of_code
                    .entry(code(requirement))
                    .or_default()
                    .insert(index);
                if covers {
                    covered.insert(code(requirement));
                }
            }
            connector_supports.extend(requirements.iter().cloned());
            let RuleControls { intended, starter } =
                controls.remove(rule.rule.id).unwrap_or_default();
            tests.push(Test {
                rule_id: rule.rule.id,
                title: rule.rule.title,
                checks: rule.versions.first().map_or("", |version| version.checks),
                last_complete_run_at,
                covers,
                partial_reasons: progress_of(rule.rule.id)
                    .map(|item| item.partial_reasons.clone())
                    .unwrap_or_default(),
                partial_run_reason: progress_of(rule.rule.id)
                    .and_then(|item| item.partial_run_reason.clone()),
                requirements,
                intended_controls: intended,
                starter_controls: starter,
            });
        }
        let last_complete_run_at = tests
            .iter()
            .filter_map(|test| test.last_complete_run_at)
            .max();
        connectors.push(Connector {
            provider: *provider,
            state,
            last_complete_run_at,
            tests,
            manual_without: Vec::new(),
        });
        supports.push(connector_supports);
    }
    for (index, connector) in connectors.iter_mut().enumerate() {
        let mut seen = BTreeSet::new();
        connector.manual_without = supports[index]
            .iter()
            .filter(|requirement| {
                providers_of_code
                    .get(&code(requirement))
                    .is_some_and(|only| only.len() == 1)
                    && seen.insert(code(requirement))
            })
            .cloned()
            .collect();
    }

    let codes = packs
        .iter()
        .map(|pack| PackCodes {
            with_test: identifiers(pack, providers_of_code.keys()),
            covered: identifiers(pack, covered.iter()),
        })
        .collect();
    Assembled { connectors, codes }
}
