//! The catalog's description of a rule: its identity, scope, fix and conditions per version.

use serde::Serialize;
use utoipa::ToSchema;

use super::{Provider, RuleIdentity, github};

/// What one version of a rule checks and how its outcomes are decided.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestRuleVersion)]
pub struct RuleVersion {
    pub version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why_it_matters: Option<&'static str>,
    pub checks: &'static str,
    pub passes_when: &'static str,
    pub fails_when: &'static str,
    pub insufficient_when: &'static str,
}

impl RuleVersion {
    /// Defaults for optional catalogue copy. Every version supplies its identity and conditions.
    pub const BASE: Self = Self {
        version: "",
        why_it_matters: None,
        checks: "",
        passes_when: "",
        fails_when: "",
        insufficient_when: "",
    };
}

#[derive(Clone, Copy, Debug)]
pub struct CatalogRule {
    pub rule: RuleIdentity,
    pub resource_scope: &'static str,
    pub how_to_fix: &'static str,
    /// Newest first. The first entry is the version this release runs; earlier
    /// entries stay so results recorded under them keep their conditions.
    pub versions: &'static [RuleVersion],
}

impl CatalogRule {
    pub fn provider(&self) -> Provider {
        self.rule.provider
    }

    pub fn knows_version(&self, version: &str) -> bool {
        self.versions.iter().any(|known| known.version == version)
    }

    /// Whether the rule's state comes from the per-run record of its schedule rather
    /// than from single captures: each GitHub capture is one pull request.
    pub fn scheduled(&self) -> bool {
        self.rule.id == github::RULE.id
    }
}
