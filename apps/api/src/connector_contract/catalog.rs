//! The catalog's description of a rule: its identity, scope, fix and conditions per version.

use serde::Serialize;
use utoipa::ToSchema;

use super::{Provider, RuleIdentity, github};

/// What one version of a rule checks and how its outcomes are decided.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestRuleVersion)]
pub(crate) struct RuleVersion {
    pub(crate) version: &'static str,
    pub(crate) checks: &'static str,
    pub(crate) passes_when: &'static str,
    pub(crate) fails_when: &'static str,
    pub(crate) insufficient_when: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CatalogRule {
    pub(crate) rule: RuleIdentity,
    pub(crate) resource_scope: &'static str,
    pub(crate) how_to_fix: &'static str,
    /// Newest first. The first entry is the version this release runs; earlier
    /// entries stay so results recorded under them keep their conditions.
    pub(crate) versions: &'static [RuleVersion],
}

impl CatalogRule {
    pub(crate) fn provider(&self) -> Provider {
        self.rule.provider
    }

    pub(crate) fn knows_version(&self, version: &str) -> bool {
        self.versions.iter().any(|known| known.version == version)
    }

    /// Whether the rule's state comes from the per-run record of its schedule rather
    /// than from single captures: each GitHub capture is one pull request.
    pub(crate) fn scheduled(&self) -> bool {
        self.rule.id == github::RULE.id
    }
}
