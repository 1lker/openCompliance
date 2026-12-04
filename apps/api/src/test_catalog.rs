//! Versioned catalog of the rules connectors run, shipped with the release.
//!
//! Each entry describes one rule in plain language and the provider permissions and
//! resource scope it needs. The framework requirements a rule can support and the
//! controls it is meant for come from the starter control library entries that name
//! it, so the catalog, the library and the framework views read one source. The API
//! refuses to start when the catalog and the library disagree.

use std::{collections::HashSet, fmt, io};

use serde::Serialize;
use utoipa::ToSchema;

use crate::{
    connector_contract::{Provider, RuleIdentity, github, google},
    control_register::starter_controls::library::{self, Library, LibraryEntry},
    framework_packs::catalogue,
    slack_connector::rules as slack,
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

/// A framework requirement the rule can provide evidence for, as a starter library entry
/// that names the rule maps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequirementRef<'a> {
    pub(crate) framework: &'a str,
    pub(crate) edition: &'a str,
    pub(crate) identifier: &'a str,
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

pub(crate) const SHIPPED: &[CatalogRule] = &[
    CatalogRule {
        rule: github::RULE,
        resource_scope: "Merged pull requests in the repository the GitHub connection is set up for.",
        how_to_fix: "Require an approving review from someone other than the author before merging, and ask for a new review after pushing more changes. When evidence is insufficient, give the GitHub App read access to pull requests and run the check again.",
        versions: &[RuleVersion {
            version: github::RULE.version,
            checks: "Every merged pull request was approved by someone other than its author, on its final changes, before it was merged.",
            passes_when: "The latest decision of an independent reviewer approves the final pull request head before the merge.",
            fails_when: "The pull request was merged without an independent approval of its final head, or the reviewer later requested changes.",
            insufficient_when: "Reviews or dismissals could not be read in full, for example because a permission is missing, GitHub limited requests or the source was unavailable.",
        }],
    },
    CatalogRule {
        rule: google::ADMIN_RULE,
        resource_scope: "The administrator roster an operator confirmed for the connected Google Workspace tenant.",
        how_to_fix: "Turn on 2-Step Verification for each listed account and enforce it in the Google Admin console. Accept or exclude every roster difference. When evidence is insufficient, reconnect Google Workspace with every requested read-only scope and run the check again.",
        versions: &[
            RuleVersion {
                version: google::ADMIN_RULE.version,
                checks: "Every active account in the confirmed administrator roster is enrolled in 2-Step Verification and has it enforced. Enrollment and enforcement are recorded as separate parts; suspended and archived administrators are reported separately.",
                passes_when: "Every administrator Google reports is in the confirmed roster or excluded with a reason, and every active roster account is enrolled and enforced.",
                fails_when: "An active roster account is not enrolled in 2-Step Verification or does not have it enforced.",
                insufficient_when: "Role assignments or a roster account could not be read, a scope was not granted, consent was withdrawn, or an administrator difference is not yet accepted or excluded.",
            },
            RuleVersion {
                version: google::RULE.version,
                checks: "Every selected super admin account is active, enrolled in 2-Step Verification and has it enforced.",
                passes_when: "Every selected account is an active super admin with 2-Step Verification enrolled and enforced.",
                fails_when: "A selected account is suspended, is not a super admin, or does not have 2-Step Verification enrolled and enforced.",
                insufficient_when: "One or more selected accounts could not be read, for example because consent was withdrawn, a permission is missing or Google was unavailable.",
            },
        ],
    },
    CatalogRule {
        rule: slack::ADMINS_TWO_FACTOR,
        resource_scope: "Active owners and admins of the connected Slack workspace.",
        how_to_fix: "Require two-factor authentication for the workspace (Admin, Security settings), or require SSO and enforce MFA at the identity provider. When evidence is insufficient, connect Slack with a workspace owner's or admin's token and run the tests again.",
        versions: &[RuleVersion {
            version: slack::ADMINS_TWO_FACTOR.version,
            checks: "Lists the workspace members with users.list (users:read) and reads the two-factor state of every active owner and admin (not deactivated, not a bot). On the Enterprise organization install it also reads each user's two-factor and SSO state, and the organization's admins and owners, with admin.users.list (admin.users:read).",
            passes_when: "Every active owner and admin has two-factor authentication on, or, on the Enterprise organization install, signs in through SSO where the operator confirmed that the identity provider enforces multi-factor authentication.",
            fails_when: "On the Enterprise organization install, an active owner or admin has neither two-factor authentication nor SSO sign-in. Without that install SSO sign-in cannot be read, so this test cannot fail.",
            insufficient_when: "The member list or admin.users.list could not be read to its last page or was refused, Slack listed no active member, the token is not an owner's or admin's so two-factor state is hidden, an owner or admin without two-factor authentication may sign in through SSO, which the workspace's plan or install does not show, or an owner or admin signs in through SSO and the operator has not confirmed that the identity provider enforces multi-factor authentication. The result names the plan.",
        }],
    },
    CatalogRule {
        rule: slack::MEMBERS_TWO_FACTOR,
        resource_scope: "Active members of the connected Slack workspace.",
        how_to_fix: "Require two-factor authentication for all members (Admin, Security settings), or require SSO with an identity provider that enforces MFA. When evidence is insufficient, connect Slack with a workspace owner's or admin's token and run the tests again.",
        versions: &[RuleVersion {
            version: slack::MEMBERS_TWO_FACTOR.version,
            checks: "Lists the workspace members with users.list (users:read) and reads the two-factor state of every active member (not deactivated, not a bot). On the Enterprise organization install it also reads each user's two-factor and SSO state with admin.users.list (admin.users:read).",
            passes_when: "Every active member has two-factor authentication on, or, on the Enterprise organization install, signs in through SSO where the operator confirmed that the identity provider enforces multi-factor authentication.",
            fails_when: "On the Enterprise organization install, an active member has neither two-factor authentication nor SSO sign-in. Without that install SSO sign-in cannot be read, so this test cannot fail.",
            insufficient_when: "The member list or admin.users.list could not be read to its last page or was refused, Slack listed no active member, the token is not an owner's or admin's so two-factor state is hidden, a member without two-factor authentication may sign in through SSO, which the workspace's plan or install does not show, or a member signs in through SSO and the operator has not confirmed that the identity provider enforces multi-factor authentication. The result names the plan.",
        }],
    },
    CatalogRule {
        rule: slack::OWNER_ADMIN_COUNT,
        resource_scope: "Active owners and admins of the connected Slack workspace.",
        how_to_fix: "Remove owner and admin roles that are not needed. When evidence is insufficient, set the limit on the Slack connection and run the tests again.",
        versions: &[RuleVersion {
            version: slack::OWNER_ADMIN_COUNT.version,
            checks: "Counts the active members with the Slack owner or admin role (users.list, users:read) and, on the Enterprise organization install, the organization's admins and owners (admin.users.list, admin.users:read), and compares the count with the limit the operator set. Slack states no number, so there is no default.",
            passes_when: "The number of active owners and admins is at most the limit.",
            fails_when: "More active owners and admins than the limit.",
            insufficient_when: "No limit is set, a listing could not be read to its last page or was refused, Slack listed no active member, or the workspace is on the Enterprise plan without the Enterprise organization install, so organization-level owners and admins cannot be read.",
        }],
    },
];

/// A defect in catalog data, or a disagreement between the catalog and the starter control
/// library. Any problem stops the API from starting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CatalogProblem {
    DuplicateRule(&'static str),
    MissingVersion(&'static str),
    CurrentVersionMismatch(&'static str),
    DuplicateVersion(&'static str),
    /// A library entry names a rule version the catalog does not describe, so its codes
    /// reach no catalog rule.
    UnknownRule {
        rule: String,
        entry: String,
        codes: Vec<String>,
    },
    /// No library entry names the rule, so it would list no requirement and no intended
    /// control.
    UnnamedRule(&'static str),
    /// A code a library entry gives the rule is not a requirement of a shipped pack.
    UnknownRequirement {
        rule: &'static str,
        codes: Vec<String>,
    },
}

/// One code as `framework/edition identifier`, the form startup errors name codes in.
fn code(requirement: &RequirementRef) -> String {
    format!(
        "{}/{} {}",
        requirement.framework, requirement.edition, requirement.identifier
    )
}

impl fmt::Display for CatalogProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateRule(rule) => write!(formatter, "{rule} is listed twice"),
            Self::MissingVersion(rule) => write!(formatter, "{rule} describes no version"),
            Self::CurrentVersionMismatch(rule) => {
                write!(
                    formatter,
                    "{rule} does not describe the version it runs first"
                )
            }
            Self::DuplicateVersion(version) => write!(formatter, "{version} is described twice"),
            Self::UnknownRule { rule, entry, codes } => write!(
                formatter,
                "starter entry {entry} names {rule}, which the test catalog does not describe, for {}",
                codes.join(", ")
            ),
            Self::UnnamedRule(rule) => write!(
                formatter,
                "{rule} is named by no starter entry, so it supports no requirement"
            ),
            Self::UnknownRequirement { rule, codes } => write!(
                formatter,
                "{rule} is mapped to {}, which no shipped framework pack has",
                codes.join(", ")
            ),
        }
    }
}

/// Checks the catalog on its own and against the starter control library: every rule the
/// library names is in the catalog, every catalog rule is named by at least one library
/// entry, and every code a rule gets from the library is a requirement of a shipped pack.
pub(crate) fn validate(
    rules: &[CatalogRule],
    library: &Library,
) -> Result<(), Vec<CatalogProblem>> {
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
        if entry.starter_entries(library).next().is_none() {
            problems.push(CatalogProblem::UnnamedRule(id));
        }
        let unknown: Vec<String> = entry
            .requirements(library)
            .iter()
            .filter(|requirement| requirement_names(requirement).is_none())
            .map(code)
            .collect();
        if !unknown.is_empty() {
            problems.push(CatalogProblem::UnknownRequirement {
                rule: id,
                codes: unknown,
            });
        }
    }
    for entry in &library.entries {
        for rule in entry.named_rules() {
            if find_version(rules, rule).is_none() {
                problems.push(CatalogProblem::UnknownRule {
                    rule: rule.to_owned(),
                    entry: entry.id.clone(),
                    codes: entry_requirements(entry).iter().map(code).collect(),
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

/// Refuses to start, and refuses to print the API contract, when the shipped test catalog or
/// the shipped starter control library is invalid or the two disagree.
pub(crate) fn ensure_shipped_valid() -> io::Result<()> {
    ensure_valid(SHIPPED, library::SHIPPED)
}

/// The one check of the catalog and the library file that runs before the API starts. It
/// reads the library as written and runs the catalog's cross-check and the library's own
/// check together, so the error lists every problem, each naming the entry, the rule and
/// the codes involved, whichever check finds it.
pub(crate) fn ensure_valid(rules: &[CatalogRule], library_file: &str) -> io::Result<()> {
    let library = library::deserialize(library_file).map_err(|problems| {
        io::Error::other(format!(
            "The shipped starter control library failed validation: {}",
            problems.join("; ")
        ))
    })?;
    let mut problems: Vec<String> = validate(rules, &library)
        .err()
        .iter()
        .flatten()
        .map(ToString::to_string)
        .collect();
    problems.extend(
        library::validate(library, catalogue::all())
            .err()
            .into_iter()
            .flatten(),
    );
    if problems.is_empty() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "The shipped test catalog and starter control library are invalid: {}",
        problems.join("; ")
    )))
}

/// Every code a library entry maps to, in the library's order.
fn entry_requirements(entry: &LibraryEntry) -> Vec<RequirementRef<'_>> {
    entry
        .mappings
        .iter()
        .flat_map(|mapping| {
            mapping
                .requirements
                .iter()
                .map(|identifier| RequirementRef {
                    framework: &mapping.framework,
                    edition: &mapping.edition,
                    identifier,
                })
        })
        .collect()
}

/// The shipped framework's name and the requirement's title.
fn requirement_names(requirement: &RequirementRef<'_>) -> Option<(&'static str, &'static str)> {
    let pack = &catalogue::find(requirement.framework, requirement.edition)?.file;
    pack.requirements
        .iter()
        .find(|entry| entry.identifier == requirement.identifier)
        .map(|entry| (pack.name.as_str(), entry.title.as_str()))
}

fn find<'a>(rules: &'a [CatalogRule], rule_id: &str) -> Option<&'a CatalogRule> {
    rules.iter().find(|entry| entry.rule.id == rule_id)
}

/// The rule that a rule identifier with its version names: any version described.
fn find_version<'a>(rules: &'a [CatalogRule], identifier: &str) -> Option<&'a CatalogRule> {
    rules.iter().find(|entry| entry.knows_version(identifier))
}

/// The shipped rule that a rule identifier with its version, such as
/// `github.change-approval@1`, names: any version this release describes.
pub(crate) fn rule_of(identifier: &str) -> Option<&'static CatalogRule> {
    find_version(SHIPPED, identifier)
}

impl CatalogRule {
    fn provider(&self) -> Provider {
        self.rule.provider
    }

    fn knows_version(&self, version: &str) -> bool {
        self.versions.iter().any(|known| known.version == version)
    }

    /// Starter library entries whose automated rule is a version of this rule: the controls
    /// the rule is meant to evidence once they are adopted.
    pub(crate) fn starter_entries<'a>(
        &self,
        library: &'a Library,
    ) -> impl Iterator<Item = &'a LibraryEntry> {
        library
            .entries
            .iter()
            .filter(|entry| entry.named_rules().any(|named| self.knows_version(named)))
    }

    /// The requirements the rule can support: the union of the codes of the starter library
    /// entries that name it, in the library's order.
    pub(crate) fn requirements<'a>(&self, library: &'a Library) -> Vec<RequirementRef<'a>> {
        let mut union = Vec::new();
        for requirement in self.starter_entries(library).flat_map(entry_requirements) {
            if !union.contains(&requirement) {
                union.push(requirement);
            }
        }
        union
    }

    /// Whether the rule's state comes from the per-run record of its schedule rather
    /// than from single captures: each GitHub capture is one pull request.
    fn scheduled(&self) -> bool {
        self.rule.id == github::RULE.id
    }
}
