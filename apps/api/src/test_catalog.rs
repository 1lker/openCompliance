//! Versioned catalog of the rules connectors run, shipped with the release.
//!
//! Each entry describes one rule in plain language, the provider permissions and
//! resource scope it needs, and the framework requirements it can support. The
//! catalog is validated against the shipped framework packs when the API starts.

use std::{collections::HashSet, io};

use serde::Serialize;
use utoipa::ToSchema;

use crate::{
    connector_contract::{Provider, RuleIdentity, github, google},
    framework_packs::catalogue,
};

pub(crate) mod routes;
mod view;

#[cfg(test)]
mod tests;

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

/// A shipped framework requirement the rule can provide evidence for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RequirementRef {
    pub(crate) framework: &'static str,
    pub(crate) edition: &'static str,
    pub(crate) identifier: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CatalogRule {
    pub(crate) rule: RuleIdentity,
    pub(crate) resource_scope: &'static str,
    pub(crate) how_to_fix: &'static str,
    pub(crate) requirements: &'static [RequirementRef],
    /// Newest first. The first entry is the version this release runs; earlier
    /// entries stay so results recorded under them keep their conditions.
    pub(crate) versions: &'static [RuleVersion],
}

const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");
const ISO27001: (&str, &str) = ("iso-iec-27001", "2022");

const fn requirement(
    pack: (&'static str, &'static str),
    identifier: &'static str,
) -> RequirementRef {
    RequirementRef {
        framework: pack.0,
        edition: pack.1,
        identifier,
    }
}

pub(crate) const SHIPPED: &[CatalogRule] = &[
    CatalogRule {
        rule: github::RULE,
        resource_scope: "Merged pull requests in the repository the GitHub connection is set up for.",
        how_to_fix: "Require an approving review from someone other than the author before merging, and ask for a new review after pushing more changes. When evidence is insufficient, give the GitHub App read access to pull requests and run the check again.",
        requirements: &[requirement(SOC2, "CC8.1"), requirement(ISO27001, "A.8.32")],
        versions: &[RuleVersion {
            version: github::RULE.version,
            checks: "Every merged pull request was approved by someone other than its author, on its final changes, before it was merged.",
            passes_when: "The latest decision of an independent reviewer approves the final pull request head before the merge.",
            fails_when: "The pull request was merged without an independent approval of its final head, or the reviewer later requested changes.",
            insufficient_when: "Reviews or dismissals could not be read in full, for example because a permission is missing, GitHub limited requests or the source was unavailable.",
        }],
    },
    CatalogRule {
        rule: google::RULE,
        resource_scope: "The super admin accounts selected in the connected Google Workspace tenant.",
        how_to_fix: "Turn on 2-Step Verification for each listed account and enforce it in the Google Admin console. When evidence is insufficient, reconnect Google Workspace with read access to users and run the check again.",
        requirements: &[
            requirement(SOC2, "CC6.1"),
            requirement(ISO27001, "A.8.2"),
            requirement(ISO27001, "A.8.5"),
        ],
        versions: &[RuleVersion {
            version: google::RULE.version,
            checks: "Every selected super admin account is active, enrolled in 2-Step Verification and has it enforced.",
            passes_when: "Every selected account is an active super admin with 2-Step Verification enrolled and enforced.",
            fails_when: "A selected account is suspended, is not a super admin, or does not have 2-Step Verification enrolled and enforced.",
            insufficient_when: "One or more selected accounts could not be read, for example because consent was withdrawn, a permission is missing or Google was unavailable.",
        }],
    },
];

/// A defect in catalog data. Any problem stops the API from starting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CatalogProblem {
    DuplicateRule(&'static str),
    MissingVersion(&'static str),
    CurrentVersionMismatch(&'static str),
    DuplicateVersion(&'static str),
    UnknownRequirement {
        rule: &'static str,
        framework: &'static str,
        edition: &'static str,
        identifier: &'static str,
    },
}

pub(crate) fn validate(rules: &[CatalogRule]) -> Result<(), Vec<CatalogProblem>> {
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    for entry in rules {
        let id = entry.rule.id;
        if !seen.insert(id) {
            problems.push(CatalogProblem::DuplicateRule(id));
        }
        match entry.versions.first() {
            None => problems.push(CatalogProblem::MissingVersion(id)),
            Some(current) if current.version != entry.rule.version => {
                problems.push(CatalogProblem::CurrentVersionMismatch(id));
            }
            Some(_) => {}
        }
        let mut versions = HashSet::new();
        for version in entry.versions {
            if !versions.insert(version.version) {
                problems.push(CatalogProblem::DuplicateVersion(version.version));
            }
        }
        for requirement in entry.requirements {
            if requirement_names(requirement).is_none() {
                problems.push(CatalogProblem::UnknownRequirement {
                    rule: id,
                    framework: requirement.framework,
                    edition: requirement.edition,
                    identifier: requirement.identifier,
                });
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Refuses to start with a catalog that names an unknown requirement or version.
pub(crate) fn ensure_valid(rules: &[CatalogRule]) -> io::Result<()> {
    validate(rules).map_err(|problems| {
        io::Error::other(format!("The shipped test catalog is invalid: {problems:?}"))
    })
}

/// The shipped framework's name and the requirement's title.
fn requirement_names(requirement: &RequirementRef) -> Option<(&'static str, &'static str)> {
    let pack = &catalogue::find(requirement.framework, requirement.edition)?.file;
    pack.requirements
        .iter()
        .find(|entry| entry.identifier == requirement.identifier)
        .map(|entry| (pack.name.as_str(), entry.title.as_str()))
}

fn find<'a>(rules: &'a [CatalogRule], rule_id: &str) -> Option<&'a CatalogRule> {
    rules.iter().find(|entry| entry.rule.id == rule_id)
}

/// The shipped rule that a rule identifier with its version, such as
/// `github.change-approval@1`, names: any version this release describes.
pub(crate) fn rule_of(identifier: &str) -> Option<&'static CatalogRule> {
    SHIPPED.iter().find(|entry| entry.knows_version(identifier))
}

impl CatalogRule {
    fn provider(&self) -> Provider {
        self.rule.provider
    }

    fn knows_version(&self, version: &str) -> bool {
        self.versions.iter().any(|known| known.version == version)
    }

    /// Whether the rule's state comes from the per-run record of its schedule rather
    /// than from single captures: each GitHub capture is one pull request.
    fn scheduled(&self) -> bool {
        self.rule.id == github::RULE.id
    }
}
