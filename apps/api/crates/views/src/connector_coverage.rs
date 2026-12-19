//! What each connector the release supports would test, and what that covers in the frameworks
//! a workspace has active.
//!
//! The list is built from the shipped test catalog, so a connector that merges with its rules
//! appears here without a change to this module. Requirement codes come only from each test's
//! direct mappings, the same source the catalog reads: a requirement a control maps to is never
//! one the control's tests support. Two counts stay apart: a requirement has an automated test
//! when a test maps to it directly, and is covered only when such a test counts now. A
//! connector's state comes from the health the connector inventory records, and a test counts
//! only when its connector is set up and not failing and the test's own latest result read its
//! whole scope in every scope the connector reads now (every subscription, project, repository or
//! domain it is configured for).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use crate::{
    access::Member,
    connector_contract::{CoverageReason, Provider, health::HealthState},
    framework_packs::Origin,
    test_catalog::{CatalogRule, DirectMappings},
    test_catalog_view::{IntendedControl, StarterControl},
};

pub mod routes;
mod scopes;
mod store;

pub(crate) use scopes::GoogleWorkspaceConfig;

/// Where a connector stands for the workspace. A connector that is not set up, has never run or is
/// failing has no test that counts as coverage; a degraded one still counts each test whose own
/// latest result read its whole scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorCoverageViewState)]
pub enum ConnectorState {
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
pub struct Requirement {
    pub framework: String,
    framework_name: String,
    edition: String,
    pub identifier: String,
    title: String,
}

/// The kind of scope a connector test reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorCoverageViewScopeKind)]
pub enum ScopeKind {
    Subscription,
    Project,
    Repository,
    Domain,
    Organization,
    Workspace,
    Account,
    Tenant,
    Org,
    Company,
    Team,
    Server,
}

/// One configured scope of a test whose latest run did not read it whole, or that no run has read
/// yet while another configured scope of the test has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCoverageViewUnreadScope)]
pub struct UnreadScope {
    /// The scope's stable identifier, as the connector records it.
    pub target_id: String,
    /// The scope's display name (such as a repository full name, subscription name, project name
    /// or domain).
    pub target_name: String,
    /// What kind of scope this is.
    pub kind: ScopeKind,
    /// Whether the connector has recorded any run for this scope. False when the scope is
    /// configured now and no run has read it yet.
    pub has_run: bool,
    /// Why the latest run of this scope read only part of it. Empty when no run has read it yet,
    /// or when no reason was recorded.
    pub reasons: Vec<CoverageReason>,
    /// Labels of test settings recorded as not set when `setting_not_set` is among `reasons`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unset_settings: Vec<String>,
    /// Labels of test settings recorded as overlapping when `overlapping_settings` is among
    /// `reasons`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlapping_settings: Vec<String>,
    /// The GitHub schedule's own reason for a partial run of this scope, when it recorded one.
    #[schema(required = true)]
    pub run_reason: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCoverageViewTest)]
pub struct Test {
    pub rule_id: &'static str,
    title: &'static str,
    /// What the version this release runs checks, in plain language.
    checks: &'static str,
    /// The newest run of this test that read its whole scope, in any scope the connector reads now.
    #[schema(required = true)]
    last_complete_run_at: Option<DateTime<Utc>>,
    /// Whether the test counts as coverage now: its connector is set up and not failing, and the
    /// test's latest result read its whole scope in every scope the connector reads now.
    pub covers: bool,
    /// Why the test's latest result read only part of its scope: the reasons the connector
    /// recorded for the scopes it did not read whole. Empty when every scope was read whole, or
    /// when no reason was recorded.
    partial_reasons: Vec<CoverageReason>,
    /// The GitHub schedule's own reason for a partial run, when it recorded one.
    #[schema(required = true)]
    partial_run_reason: Option<String>,
    /// The configured scopes of this test that were not read whole in their latest run, or that
    /// no run has read yet while another configured scope has. Empty when every configured scope
    /// was read whole, or when the connector is not set up or has not run the test yet.
    pub unread_scopes: Vec<UnreadScope>,
    /// The requirements of the active frameworks the test provides evidence for.
    pub requirements: Vec<Requirement>,
    /// The workspace's controls whose current revision names the test.
    intended_controls: Vec<IntendedControl>,
    /// Starter controls that name the test and that the workspace has not adopted.
    starter_controls: Vec<StarterControl>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCoverageViewConnector)]
pub struct Connector {
    pub provider: Provider,
    pub state: ConnectorState,
    pub health: HealthState,
    /// The newest complete run of any of the connector's tests.
    #[schema(required = true)]
    last_complete_run_at: Option<DateTime<Utc>>,
    pub tests: Vec<Test>,
    /// Requirements of the active frameworks that only this connector's tests would cover: they
    /// stay manual evidence if the connector is never connected.
    pub manual_without: Vec<Requirement>,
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
    /// Requirements a shipped test maps to directly, whether or not its connector is connected.
    with_test: i64,
    /// Requirements no shipped test maps to directly, so with manual evidence only.
    manual_only: i64,
    /// Requirements covered by a shipped test that maps to them directly, whose connector is set
    /// up and not failing and whose latest result read its whole scope in every scope the
    /// connector reads now.
    covered: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCoverageView)]
pub struct Coverage {
    pub(crate) access: Member,
    /// The workspace's active frameworks, in the order they were recorded.
    frameworks: Vec<Framework>,
    /// Every connector the release supports, in catalog order.
    connectors: Vec<Connector>,
}

/// What the test catalog recorded for one rule in the workspace.
#[derive(Clone, Debug)]
pub struct Progress {
    pub rule_id: &'static str,
    pub provider: Provider,
    pub health: HealthState,
    /// A recorded result, including a run that could not read the whole scope.
    pub has_run: bool,
    pub last_complete_run_at: Option<DateTime<Utc>>,
    /// Whether every scope the connector is configured to read for the test has a latest result
    /// that read its whole scope. A configured scope with no result has not been read.
    pub read_whole_scope: bool,
    /// The reasons the latest results of the scopes that were not read whole record.
    pub partial_reasons: Vec<CoverageReason>,
    /// The first reason the GitHub schedule recorded for a repository that was not read whole.
    pub partial_run_reason: Option<String>,
    /// The configured scopes whose latest result did not read them whole, or that have no result
    /// yet while another configured scope of the test has.
    pub unread_scopes: Vec<UnreadScope>,
}

/// An active framework of the workspace and the shipped requirement codes its counts read.
pub struct ActivePack {
    pub id: i64,
    pub origin: Origin,
    pub framework: String,
    pub edition: String,
    pub name: String,
}

impl ActivePack {
    fn names(&self, framework: &str, edition: &str) -> bool {
        self.origin == Origin::Shipped && self.framework == framework && self.edition == edition
    }
}

/// The controls the workspace has, and the starter controls it could adopt, for each rule.
#[derive(Default)]
pub struct RuleControls {
    pub(crate) intended: Vec<IntendedControl>,
    pub(crate) starter: Vec<StarterControl>,
}

type Code = (String, String, String);

/// The requirements of the active shipped frameworks a rule maps to directly, in the order of its
/// mappings.
fn supported(
    rule: &CatalogRule,
    direct: &DirectMappings,
    packs: &[ActivePack],
) -> Vec<Requirement> {
    direct
        .of(rule.rule.id)
        .iter()
        .filter(|supported| {
            packs
                .iter()
                .any(|pack| pack.names(supported.framework, supported.edition))
        })
        .map(|supported| Requirement {
            framework: supported.framework.to_owned(),
            framework_name: supported.framework_name.to_owned(),
            edition: supported.edition.to_owned(),
            identifier: supported.identifier.to_owned(),
            title: supported.title.to_owned(),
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
pub struct PackCodes {
    pub with_test: Vec<String>,
    pub covered: Vec<String>,
}

/// The identifiers among `codes` that belong to the shipped framework `pack` names.
fn identifiers<'a>(pack: &ActivePack, codes: impl Iterator<Item = &'a Code>) -> Vec<String> {
    codes
        .filter(|(framework, edition, _)| pack.names(framework, edition))
        .map(|(_, _, identifier)| identifier.clone())
        .collect()
}

pub struct Assembled {
    pub connectors: Vec<Connector>,
    /// One entry per active pack, in the order given.
    pub codes: Vec<PackCodes>,
}

/// Every connector the catalog's rules name, in catalog order.
pub(crate) fn providers(rules: &[CatalogRule]) -> Vec<Provider> {
    let mut providers: Vec<Provider> = Vec::new();
    for rule in rules {
        if !providers.contains(&rule.rule.provider) {
            providers.push(rule.rule.provider);
        }
    }
    providers
}

// Coverage and setup progress also need a completed run. Connection health
// itself is the recorded fact, even after a reconnect or before a first run.
fn health_of(progress: &[Progress], provider: Provider) -> HealthState {
    progress
        .iter()
        .find(|item| item.provider == provider)
        .map_or(HealthState::NotConfigured, |item| item.health)
}

fn state_of(progress: &[Progress], provider: Provider) -> ConnectorState {
    ConnectorState::of(
        health_of(progress, provider),
        progress
            .iter()
            .any(|item| item.provider == provider && item.has_run),
    )
}

/// A checklist explanation without targets, credentials or setting values.
#[derive(Serialize, ToSchema)]
pub struct SetupConnector {
    pub provider: Provider,
    pub state: ConnectorState,
    pub reason: Option<CoverageReason>,
}

/// Each configured connector in catalog order, with the same state as the coverage view.
pub(crate) fn connector_states(
    rules: &[CatalogRule],
    progress: &[Progress],
    settings: &BTreeSet<(String, String)>,
) -> Vec<SetupConnector> {
    providers(rules)
        .into_iter()
        .filter_map(|provider| {
            let state = state_of(progress, provider);
            if state == ConnectorState::NotSetUp {
                return None;
            }
            let tests = progress.iter().filter(|item| item.provider == provider);
            // Before a first result, consult the workspace settings. After a run the
            // recorded blocking reason is authoritative until that test runs again.
            let needs_setting = tests.clone().all(|test| {
                if test.has_run {
                    return test
                        .partial_reasons
                        .contains(&CoverageReason::SettingNotSet);
                }
                crate::test_catalog::parameters(test.rule_id).is_some_and(|rule| {
                    rule.parameters.iter().any(|parameter| {
                        parameter.default.is_none()
                            && !settings
                                .contains(&(test.rule_id.to_owned(), parameter.key.to_owned()))
                    })
                })
            });
            let reason = if needs_setting && state != ConnectorState::Failing {
                Some(CoverageReason::SettingNotSet)
            } else if state == ConnectorState::Degraded {
                tests
                    .flat_map(|test| test.partial_reasons.iter())
                    .copied()
                    .min()
            } else {
                None
            };
            Some(SetupConnector {
                provider,
                state,
                reason,
            })
        })
        .collect()
}

/// Builds the connector list and the requirement codes behind the framework counts from the
/// catalog, its direct mappings, what each rule has done in the workspace and its active
/// frameworks.
pub fn assemble(
    rules: &[CatalogRule],
    direct: &DirectMappings,
    packs: &[ActivePack],
    progress: &[Progress],
    mut controls: BTreeMap<&'static str, RuleControls>,
) -> Assembled {
    let providers = providers(rules);
    let progress_of = |rule_id: &str| progress.iter().find(|item| item.rule_id == rule_id);

    let mut providers_of_code: BTreeMap<Code, BTreeSet<usize>> = BTreeMap::new();
    let mut covered: BTreeSet<Code> = BTreeSet::new();
    let mut connectors = Vec::with_capacity(providers.len());
    let mut supports: Vec<Vec<Requirement>> = Vec::new();
    for (index, provider) in providers.iter().enumerate() {
        let state = state_of(progress, *provider);
        let mut tests = Vec::new();
        let mut connector_supports = Vec::new();
        for rule in rules.iter().filter(|rule| rule.rule.provider == *provider) {
            let last_complete_run_at =
                progress_of(rule.rule.id).and_then(|item| item.last_complete_run_at);
            let read_whole_scope =
                progress_of(rule.rule.id).is_some_and(|item| item.read_whole_scope);
            let covers = state.counts() && read_whole_scope;
            let requirements = supported(rule, direct, packs);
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
            let unread_scopes = if state == ConnectorState::NotSetUp || covers {
                Vec::new()
            } else {
                progress_of(rule.rule.id)
                    .map(|item| item.unread_scopes.clone())
                    .unwrap_or_default()
            };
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
                unread_scopes,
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
            health: health_of(progress, *provider),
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
