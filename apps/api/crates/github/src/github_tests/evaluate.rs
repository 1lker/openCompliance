//! Decides each settings rule from what GitHub answered. Pure: no reads, no clock.
//!
//! Every source is read or has a gap. A rule passes as soon as one source shows the setting
//! on, because GitHub enforces every applicable source; it fails only when every source it
//! needs was read and none shows the setting on; otherwise its evidence is insufficient and
//! names the gaps.

use std::collections::BTreeMap;

use serde_json::Value;

use super::rules::ORGANIZATION_ADMINISTRATION;
use crate::connector_contract::{CoverageReason, FailingResource, Outcome};

/// Why a source has no answer: the permission the installation has not accepted, or another
/// coverage reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gap {
    pub reason: CoverageReason,
    /// The GitHub App permission the read needs, when that is why it was not read.
    pub permission: Option<&'static str>,
    /// What GitHub documents its answer to mean, when it answered with one it documents.
    pub answer: Option<&'static str>,
    /// Why the read failed when it is a connection or credential failure (for example HTTP 401),
    /// distinct from a documented per-repository feature answer (`answer`) so connection health
    /// never treats it as reached.
    pub detail: Option<&'static str>,
    /// What GitHub's answer left out, when it answered without a fact the test needs.
    pub left_out: Option<&'static str>,
}

impl Gap {
    pub fn missing(permission: &'static str) -> Self {
        Self {
            reason: CoverageReason::MissingPermission,
            permission: Some(permission),
            answer: None,
            detail: None,
            left_out: None,
        }
    }

    pub fn because(reason: CoverageReason) -> Self {
        Self {
            reason,
            permission: None,
            answer: None,
            detail: None,
            left_out: None,
        }
    }

    /// GitHub answered with a status it documents as `answer`.
    pub fn answered(reason: CoverageReason, answer: &'static str) -> Self {
        Self {
            reason,
            permission: None,
            answer: Some(answer),
            detail: None,
            left_out: None,
        }
    }

    /// GitHub answered, but left out `left_out`.
    pub fn not_stated(left_out: &'static str) -> Self {
        Self {
            left_out: Some(left_out),
            ..Self::because(CoverageReason::NotStated)
        }
    }

    /// GitHub refused the credentials (HTTP 401): distinct from a missing permission and never
    /// marks the connection as reached.
    pub fn authentication() -> Self {
        Self {
            reason: CoverageReason::CredentialRefused,
            permission: None,
            answer: None,
            detail: Some("GitHub refused the credentials"),
            left_out: None,
        }
    }

    /// A GitHub response exceeded the deployment's allowed response size limit.
    pub fn response_too_large() -> Self {
        Self {
            reason: CoverageReason::SourceUnavailable,
            permission: None,
            answer: None,
            detail: Some(open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE),
            left_out: None,
        }
    }
}

pub type Source<T> = Result<T, Gap>;

/// Classic branch protection on the default branch, when GitHub answered.
#[derive(Clone, Debug, PartialEq)]
pub enum BranchProtection {
    /// GitHub returned classic branch protection settings (HTTP 200).
    Protected(Value),
    /// GitHub reported the branch as not protected (HTTP 404).
    Unprotected,
    /// GitHub answered 403 that branch protection is not available on this plan for private
    /// repositories.
    UnavailableOnPlan,
}

/// Active rulesets on the default branch, when GitHub answered.
#[derive(Clone, Debug, PartialEq)]
pub enum BranchRules {
    /// GitHub listed the active rules for the default branch (HTTP 200).
    Rules(Vec<Value>),
    /// GitHub answered 403 that rulesets are not available on this plan for private repositories.
    UnavailableOnPlan,
}

/// What GitHub answered for a code scanning source on the repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeScanningState {
    /// Default setup is configured, or at least one analysis of the default branch exists.
    On,
    /// Default setup is not configured, or no analysis of the default branch exists.
    Off,
    /// GitHub answered 403 that code scanning is not enabled for this repository.
    Disabled,
    /// GitHub answered 403 that GitHub Advanced Security must be enabled for this repository to
    /// use code scanning.
    AdvancedSecurityDisabled,
}

/// What was read about one repository's default branch and settings.
#[derive(Clone, Debug, PartialEq)]
pub struct RepositoryFacts {
    pub default_branch: String,
    /// Classic branch protection on the default branch.
    pub protection: Source<BranchProtection>,
    /// Every active rule that applies to the default branch, from repository and
    /// organization rulesets.
    pub rules: Source<BranchRules>,
    /// Whether a CODEOWNERS file exists in .github/, the root or docs/.
    pub code_owners_file: Source<bool>,
    /// Whether Dependabot alerts are enabled.
    pub dependabot_alerts: Source<bool>,
    /// Secret scanning and push protection statuses, such as `enabled` or `disabled`.
    pub secret_scanning: Source<(Option<String>, Option<String>)>,
    /// Code scanning on the default branch.
    pub code_scanning: CodeScanning,
    /// The open Dependabot, code scanning and secret scanning alerts.
    pub alerts: super::alerts::OpenAlerts,
    /// Every Dependabot alert that is not fixed, as GitHub lists it. `None` when the run did not
    /// ask, because the workspace keeps them out of its vulnerability register.
    pub unfixed_dependabot: Option<Source<Vec<serde_json::Value>>>,
    /// Whether the repository is archived. GitHub lists no Dependabot alerts of one that is.
    pub archived: bool,
    /// The repository's `owner/name` as GitHub shows it now, which a rename or a transfer
    /// changes while its ID stays.
    pub full_name: String,
    /// `public`, `private` or `internal`, as GitHub shows it; `None` when it does not.
    pub visibility: Option<String>,
    /// Whether Issues is enabled on the repository (`has_issues` on `GET /repositories/{id}`).
    pub has_issues: Option<bool>,
    /// Open and recent closed repository issues (excluding pull requests) for the configured
    /// security issue label. `None` when Issues is disabled or required settings are unset.
    pub security_issues: Option<Source<Vec<super::security_issues::SecurityIssue>>>,
}

/// What was read about code scanning on a repository's default branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeScanning {
    /// Whether default setup is configured, read with Administration (read).
    pub default_setup: Source<CodeScanningState>,
    /// Whether any analysis of the default branch exists, as advanced setup uploads them, listed
    /// with Code scanning alerts (read). `None` when default setup already shows code scanning
    /// on, so the analyses were not listed.
    pub analyses: Option<Source<CodeScanningState>>,
}

/// One GitHub account as an organization listing names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Account {
    pub id: u64,
    pub login: String,
}

/// Which accounts of the organization a listing reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountKind {
    Members,
    OutsideCollaborators,
}

impl AccountKind {
    fn noun(self, count: usize) -> &'static str {
        match (self, count) {
            (Self::Members, 1) => "member",
            (Self::Members, _) => "members",
            (Self::OutsideCollaborators, 1) => "outside collaborator",
            (Self::OutsideCollaborators, _) => "outside collaborators",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Members => "member",
            Self::OutsideCollaborators => "outside-collaborator",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Members => "Member",
            Self::OutsideCollaborators => "Outside collaborator",
        }
    }
}

/// What was read about one kind of account of the organization: every account, and the accounts
/// each two-factor filter returned, each listing through every page.
#[derive(Clone, Debug, PartialEq)]
pub struct TwoFactorAccounts {
    pub kind: AccountKind,
    pub all: Source<Vec<Account>>,
    /// `filter=2fa_disabled`: accounts without two-factor authentication.
    pub disabled: Source<Vec<Account>>,
    /// `filter=2fa_insecure`: accounts that rely only on an insecure method.
    pub insecure: Source<Vec<Account>>,
}

/// What was read about the installation's organization.
#[derive(Clone, Debug, PartialEq)]
pub struct OrganizationFacts {
    /// Whether the installation has accepted Organization administration (read). GitHub shows
    /// the organization's two-factor requirement only to its owners, so without it no value
    /// decides the rule.
    pub administration: bool,
    /// `two_factor_requirement_enabled` from the organization; `None` when GitHub leaves it out.
    pub rest: Source<Option<bool>>,
    /// `requiresTwoFactorAuthentication` from GraphQL, read only when the REST field is empty.
    pub graphql: Option<Source<Option<bool>>>,
}

/// One rule's decision with the facts it rests on.
#[derive(Clone, Debug, PartialEq)]
pub struct Evaluation {
    pub outcome: Outcome,
    pub gaps: Vec<Gap>,
    /// `(key, label, detail)` of each fact the decision rests on.
    pub facts: Vec<(String, String, String)>,
    /// How many of the last facts each name one account of the kind that a two-factor filter
    /// returned. A recorded result keeps as many of them as its export allows and counts the rest
    /// in one fact ([`left_out`]).
    pub named: Option<(AccountKind, usize)>,
}

/// A source's answer to one question: on, off, or unread.
type Finding = Source<bool>;

/// Whether any source shows the setting on. A gap matters only when no source shows it on.
fn any_on(findings: &[Finding]) -> Source<bool> {
    if findings.contains(&Ok(true)) {
        return Ok(true);
    }
    match findings.iter().find_map(|finding| finding.err()) {
        Some(gap) => Err(gap),
        None => Ok(false),
    }
}

fn gaps(findings: &[Finding]) -> Vec<Gap> {
    let mut gaps: Vec<Gap> = findings
        .iter()
        .filter_map(|finding| finding.err())
        .collect();
    gaps.dedup();
    gaps
}

fn decide(
    on: Source<bool>,
    findings: &[Finding],
    facts: Vec<(String, String, String)>,
) -> Evaluation {
    match on {
        Ok(true) => Evaluation {
            outcome: Outcome::Passed,
            gaps: Vec::new(),
            facts,
            named: None,
        },
        Ok(false) => Evaluation {
            outcome: Outcome::Failed,
            gaps: Vec::new(),
            facts,
            named: None,
        },
        Err(_) => Evaluation {
            outcome: Outcome::InsufficientEvidence,
            gaps: gaps(findings),
            facts,
            named: None,
        },
    }
}

/// Every rule of the given `type` among the rules for the branch.
fn rules_of<'a>(rules: &'a [Value], kind: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
    rules
        .iter()
        .filter(move |rule| rule.get("type").and_then(Value::as_str) == Some(kind))
}

fn flag(value: &Value, pointer: &str) -> bool {
    value.pointer(pointer).and_then(Value::as_bool) == Some(true)
}

fn count(value: &Value, pointer: &str) -> u64 {
    value.pointer(pointer).and_then(Value::as_u64).unwrap_or(0)
}

fn listed(value: &Value, pointer: &str) -> usize {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

/// A classic protection finding: unprotected or unavailable on the plan reads as off.
fn classic(facts: &RepositoryFacts, test: impl Fn(&Value) -> bool) -> Finding {
    facts
        .protection
        .as_ref()
        .map(|protection| match protection {
            BranchProtection::Protected(value) => test(value),
            BranchProtection::Unprotected | BranchProtection::UnavailableOnPlan => false,
        })
        .map_err(|gap| *gap)
}

/// A rules finding: true when any rule of `kind` passes `test`.
fn ruled(facts: &RepositoryFacts, kind: &str, test: impl Fn(&Value) -> bool) -> Finding {
    facts
        .rules
        .as_ref()
        .map(|rules| match rules {
            BranchRules::Rules(rules) => rules_of(rules, kind).any(&test),
            BranchRules::UnavailableOnPlan => false,
        })
        .map_err(|gap| *gap)
}

fn describe(finding: &Finding, on: &str, off: &str) -> String {
    match finding {
        Ok(true) => on.to_owned(),
        Ok(false) => off.to_owned(),
        Err(gap) => unread(gap),
    }
}

pub fn unread(gap: &Gap) -> String {
    match (gap.permission, gap.answer, gap.detail) {
        (Some(permission), _, _) => {
            format!("Not read: the GitHub App has not been granted {permission} (read).")
        }
        (None, Some(answer), _) => format!("Not read: {answer}."),
        (None, None, Some(detail)) => format!("Not read: {}.", detail.trim_end_matches('.')),
        (None, None, None) => match gap.left_out {
            Some(left_out) => format!("GitHub answered, but did not state {left_out}."),
            None => format!("Not read: {}.", gap.reason.as_str().replace('_', " ")),
        },
    }
}

fn fact(key: &str, label: &str, detail: String) -> (String, String, String) {
    (key.to_owned(), label.to_owned(), detail)
}

fn protection_facts(facts: &RepositoryFacts) -> Vec<(String, String, String)> {
    let branch = &facts.default_branch;
    let classic = match &facts.protection {
        Ok(BranchProtection::Protected(_)) => format!("Branch protection is on for {branch}."),
        // Classic protection only: a ruleset that protects the branch is the next fact.
        Ok(BranchProtection::Unprotected) => {
            format!("Classic branch protection is off for {branch}.")
        }
        Ok(BranchProtection::UnavailableOnPlan) => {
            "Branch protection is not available on this GitHub plan for private repositories. Upgrade the plan or make the repository public to enable it.".to_owned()
        }
        Err(gap) => unread(gap),
    };
    let rules = match &facts.rules {
        Ok(BranchRules::Rules(rules)) if rules.is_empty() => {
            format!("No active rule applies to {branch}.")
        }
        Ok(BranchRules::Rules(rules)) => {
            let mut kinds: Vec<&str> = rules
                .iter()
                .filter_map(|rule| rule.get("type").and_then(Value::as_str))
                .collect();
            kinds.sort_unstable();
            kinds.dedup();
            format!(
                "{} active rules apply to {branch}: {}.",
                rules.len(),
                kinds.join(", ")
            )
        }
        Ok(BranchRules::UnavailableOnPlan) => {
            "Rulesets are not available on this GitHub plan for private repositories. Upgrade the plan or make the repository public to enable them.".to_owned()
        }
        Err(gap) => unread(gap),
    };
    vec![
        fact("classic-protection", "Classic branch protection", classic),
        fact("rulesets", "Active rules for the branch", rules),
    ]
}

pub fn branch_protected(facts: &RepositoryFacts) -> Evaluation {
    let findings = [
        facts
            .protection
            .as_ref()
            .map(|protection| matches!(protection, BranchProtection::Protected(_)))
            .map_err(|gap| *gap),
        facts
            .rules
            .as_ref()
            .map(|rules| matches!(rules, BranchRules::Rules(rules) if !rules.is_empty()))
            .map_err(|gap| *gap),
    ];
    decide(any_on(&findings), &findings, protection_facts(facts))
}

pub fn approving_reviews(facts: &RepositoryFacts) -> Evaluation {
    let classic_count = facts
        .protection
        .as_ref()
        .ok()
        .and_then(|protection| match protection {
            BranchProtection::Protected(protection) => Some(count(
                protection,
                "/required_pull_request_reviews/required_approving_review_count",
            )),
            BranchProtection::Unprotected | BranchProtection::UnavailableOnPlan => None,
        });
    let rule_count = facts.rules.as_ref().ok().map(|rules| match rules {
        BranchRules::Rules(rules) => rules_of(rules, "pull_request")
            .map(|rule| count(rule, "/parameters/required_approving_review_count"))
            .max()
            .unwrap_or(0),
        BranchRules::UnavailableOnPlan => 0,
    });
    let findings = [
        classic(facts, |protection| {
            count(
                protection,
                "/required_pull_request_reviews/required_approving_review_count",
            ) >= 1
        }),
        ruled(facts, "pull_request", |rule| {
            count(rule, "/parameters/required_approving_review_count") >= 1
        }),
    ];
    let effective = classic_count.unwrap_or(0).max(rule_count.unwrap_or(0));
    let mut detail = protection_facts(facts);
    detail.push(fact(
        "required-approving-reviews",
        "Required approving reviews",
        match any_on(&findings) {
            Err(gap) => unread(&gap),
            Ok(_) => format!("{effective} approving reviews are required before merge."),
        },
    ));
    decide(any_on(&findings), &findings, detail)
}

pub fn stale_approvals(facts: &RepositoryFacts) -> Evaluation {
    let findings = [
        classic(facts, |protection| {
            flag(
                protection,
                "/required_pull_request_reviews/dismiss_stale_reviews",
            ) || flag(
                protection,
                "/required_pull_request_reviews/require_last_push_approval",
            )
        }),
        ruled(facts, "pull_request", |rule| {
            flag(rule, "/parameters/dismiss_stale_reviews_on_push")
                || flag(rule, "/parameters/require_last_push_approval")
        }),
    ];
    let mut detail = protection_facts(facts);
    detail.push(fact(
        "stale-approvals",
        "New commits after approval",
        describe(
            &any_on(&findings),
            "Approvals are dismissed, or the last push needs approval, when new commits are pushed.",
            "Approvals stay in place when new commits are pushed.",
        ),
    ));
    decide(any_on(&findings), &findings, detail)
}

pub fn force_push_and_deletion(facts: &RepositoryFacts) -> Evaluation {
    let blocked = |setting: &'static str, rule: &'static str| {
        let findings = [
            classic(facts, |protection| {
                protection.pointer(setting).and_then(Value::as_bool) == Some(false)
            }),
            ruled(facts, rule, |_| true),
        ];
        (any_on(&findings), findings)
    };
    let (force, force_findings) = blocked("/allow_force_pushes/enabled", "non_fast_forward");
    let (deletion, deletion_findings) = blocked("/allow_deletions/enabled", "deletion");
    let mut detail = protection_facts(facts);
    detail.push(fact(
        "force-push",
        "Force pushes",
        describe(
            &force,
            "Force pushes are blocked.",
            "Force pushes are allowed.",
        ),
    ));
    detail.push(fact(
        "deletion",
        "Branch deletion",
        describe(&deletion, "Deletion is blocked.", "Deletion is allowed."),
    ));
    let on = match (force, deletion) {
        (Ok(false), _) | (_, Ok(false)) => Ok(false),
        (Ok(true), Ok(true)) => Ok(true),
        (Err(gap), _) | (_, Err(gap)) => Err(gap),
    };
    let findings: Vec<Finding> = force_findings
        .into_iter()
        .chain(deletion_findings)
        .collect();
    decide(on, &findings, detail)
}

pub fn status_checks(facts: &RepositoryFacts) -> Evaluation {
    let findings = [
        classic(facts, |protection| {
            listed(protection, "/required_status_checks/contexts") > 0
                || listed(protection, "/required_status_checks/checks") > 0
        }),
        ruled(facts, "required_status_checks", |rule| {
            listed(rule, "/parameters/required_status_checks") > 0
        }),
    ];
    let mut detail = protection_facts(facts);
    detail.push(fact(
        "required-status-checks",
        "Required status checks",
        describe(
            &any_on(&findings),
            "At least one status check must pass before merge.",
            "No status check is required before merge.",
        ),
    ));
    decide(any_on(&findings), &findings, detail)
}

pub fn code_owner_review(facts: &RepositoryFacts) -> Evaluation {
    let review = [
        classic(facts, |protection| {
            flag(
                protection,
                "/required_pull_request_reviews/require_code_owner_reviews",
            )
        }),
        ruled(facts, "pull_request", |rule| {
            flag(rule, "/parameters/require_code_owner_review")
        }),
    ];
    let required = any_on(&review);
    let file = facts.code_owners_file;
    let mut detail = protection_facts(facts);
    detail.push(fact(
        "code-owner-review",
        "Code owner review",
        describe(
            &required,
            "Code owner review is required.",
            "Code owner review is not required.",
        ),
    ));
    detail.push(fact(
        "codeowners-file",
        "CODEOWNERS file",
        describe(
            &file,
            "A CODEOWNERS file exists on the default branch.",
            "No CODEOWNERS file exists in .github/, the root or docs/.",
        ),
    ));
    let on = match (required, file) {
        // Without a CODEOWNERS file the rule fails whether or not review is required.
        (Ok(false), _) | (_, Ok(false)) => Ok(false),
        (Ok(true), Ok(true)) => Ok(true),
        (Err(gap), _) | (_, Err(gap)) => Err(gap),
    };
    let findings: Vec<Finding> = review.into_iter().chain([file]).collect();
    decide(on, &findings, detail)
}

pub fn dependabot_alerts(facts: &RepositoryFacts) -> Evaluation {
    let finding = facts.dependabot_alerts;
    let detail = vec![fact(
        "dependabot-alerts",
        "Dependabot alerts",
        describe(
            &finding,
            "Dependabot alerts are enabled.",
            "Dependabot alerts are not enabled.",
        ),
    )];
    decide(finding, &[finding], detail)
}

pub fn secret_scanning(facts: &RepositoryFacts) -> Evaluation {
    let finding: Finding = match &facts.secret_scanning {
        Err(gap) => Err(*gap),
        Ok((scanning, push)) => match (scanning.as_deref(), push.as_deref()) {
            (Some("enabled"), Some("enabled")) => Ok(true),
            (Some("disabled"), _) | (_, Some("disabled")) => Ok(false),
            (None, _) => Err(Gap::not_stated("whether secret scanning is on")),
            _ => Err(Gap::not_stated("whether push protection is on")),
        },
    };
    let shown = |value: Option<&String>| value.map_or("not shown", String::as_str).to_owned();
    let (scanning, push) = facts
        .secret_scanning
        .as_ref()
        .map(|(scanning, push)| (shown(scanning.as_ref()), shown(push.as_ref())))
        .unwrap_or_else(|gap| (unread(gap), unread(gap)));
    let detail = vec![
        fact("secret-scanning", "Secret scanning", scanning),
        fact("push-protection", "Push protection", push),
    ];
    decide(finding, &[finding], detail)
}

pub fn organization_two_factor(facts: &OrganizationFacts) -> Evaluation {
    let finding: Finding = match (&facts.rest, &facts.graphql) {
        _ if !facts.administration => Err(Gap::missing(ORGANIZATION_ADMINISTRATION)),
        (Ok(Some(required)), _) => Ok(*required),
        (Ok(None), Some(Ok(Some(true)))) => Ok(true),
        (Err(gap), _) | (Ok(None), Some(Err(gap))) => Err(*gap),
        (Ok(None), _) => Err(Gap::not_stated(
            "whether the organization requires two-factor authentication",
        )),
    };
    let detail = vec![fact(
        "two-factor-requirement",
        "Two-factor requirement",
        describe(
            &finding,
            "The organization requires two-factor authentication.",
            "The organization does not require two-factor authentication.",
        ),
    )];
    decide(finding, &[finding], detail)
}

impl CodeScanning {
    /// Historical analyses cannot override an explicit feature or plan refusal.
    /// Unconfigured default setup alone still allows advanced setup.
    pub fn on(self) -> Source<bool> {
        use CodeScanningState::{AdvancedSecurityDisabled, Disabled, On};
        match (self.default_setup, self.analyses) {
            (Err(gap), _) | (_, Some(Err(gap))) if gap.reason == CoverageReason::OutOfLicence => {
                Err(gap)
            }
            (Ok(Disabled | AdvancedSecurityDisabled), _)
            | (_, Some(Ok(Disabled | AdvancedSecurityDisabled))) => Ok(false),
            (Ok(On), _) | (_, Some(Ok(On))) => Ok(true),
            (Err(gap), _) | (_, Some(Err(gap))) => Err(gap),
            _ => Ok(false),
        }
    }
}

pub fn code_scanning(facts: &RepositoryFacts) -> Evaluation {
    let CodeScanning {
        default_setup,
        analyses,
    } = facts.code_scanning;
    let branch = &facts.default_branch;
    let mut detail = vec![fact(
        "code-scanning-default-setup",
        "Code scanning default setup",
        match default_setup {
            Ok(CodeScanningState::On) => "Default setup is configured.".to_owned(),
            Ok(CodeScanningState::Off) => "Default setup is not configured.".to_owned(),
            Ok(CodeScanningState::Disabled) => "Code scanning is off.".to_owned(),
            Ok(CodeScanningState::AdvancedSecurityDisabled) => {
                "Code scanning is off: GitHub Advanced Security is not enabled for this repository."
                    .to_owned()
            }
            Err(gap) => unread(&gap),
        },
    )];
    if let Some(analyses) = analyses {
        detail.push(fact(
            "code-scanning-analyses",
            "Code scanning analyses",
            match analyses {
                Ok(CodeScanningState::On) => format!("Code scanning analyses of {branch} exist."),
                Ok(CodeScanningState::Off) => {
                    format!("No code scanning analysis of {branch} exists.")
                }
                Ok(CodeScanningState::Disabled) => "Code scanning is off.".to_owned(),
                Ok(CodeScanningState::AdvancedSecurityDisabled) => {
                    "Code scanning is off: GitHub Advanced Security is not enabled for this repository."
                        .to_owned()
                }
                Err(gap) => unread(&gap),
            },
        ));
    }
    let mut gaps = Vec::new();
    let outcome = if facts.code_scanning.on() == Ok(true) {
        // Either source can confirm scanning without the other.
        Outcome::Passed
    } else {
        gaps.extend(default_setup.err());
        gaps.extend(analyses.and_then(Result::err));
        // Off because the plan lacks GitHub Advanced Security: say so as the reason, so the
        // result does not read like a read that broke.
        if default_setup == Ok(CodeScanningState::AdvancedSecurityDisabled)
            || analyses == Some(Ok(CodeScanningState::AdvancedSecurityDisabled))
        {
            gaps.push(Gap::answered(
                CoverageReason::OutOfLicence,
                "GitHub Advanced Security is not enabled for this repository",
            ));
        }
        gaps.dedup();
        Outcome::InsufficientEvidence
    };
    Evaluation {
        outcome,
        gaps,
        facts: detail,
        named: None,
    }
}

/// The filter of the unfiltered listing, and the two-factor filters GitHub applies to the
/// organization's listings of members and outside collaborators:
/// https://docs.github.com/en/rest/orgs/members#list-organization-members
pub const EVERY_ACCOUNT: &str = "all";
pub const WITHOUT_TWO_FACTOR: &str = "2fa_disabled";
pub(crate) const INSECURE_TWO_FACTOR: &str = "2fa_insecure";

/// A listing's accounts by ID, each once: an account that moved from one page to the next while
/// the pages were read is listed twice, and the first answer stands.
fn by_id(listed: &[Account]) -> BTreeMap<u64, &Account> {
    let mut accounts = BTreeMap::new();
    for account in listed {
        accounts.entry(account.id).or_insert(account);
    }
    accounts
}

/// The fact that counts the named accounts a recorded result leaves out to stay within its
/// export size.
pub fn left_out(kind: AccountKind, count: usize) -> (String, String, String) {
    fact(
        &format!("{}-not-listed", kind.key()),
        "Not listed",
        format!(
            "{count} more {} that the two-factor filters returned are counted above and not listed here.",
            kind.noun(count)
        ),
    )
}

/// What follows an account's login and ID in the fact that names it.
const NAMED_FILTER: &str = ", returned by the ";

/// The account a fact of [`two_factor_accounts`] names, as a resource an exception can accept:
/// its GitHub ID, which a rename keeps, and its login. `None` for any other fact.
pub fn named_account(fact: &(String, String, String)) -> Option<FailingResource> {
    let (named, _) = fact.2.split_once(NAMED_FILTER)?;
    let (login, id) = named.strip_suffix(')')?.rsplit_once(" (ID ")?;
    (fact.0.ends_with(&format!("-{id}")) && !login.is_empty())
        .then(|| FailingResource::new(format!("github-account/{id}"), login))
}

/// The members, or the outside collaborators, without two-factor authentication or with only an
/// insecure method. Every listing must be read in full and the filtered listings must agree with
/// the unfiltered one: a filtered listing that returned every account may be a filter GitHub
/// ignored, and one that names an account the unfiltered listing did not was read while the
/// organization changed. Either decides nothing and names no account.
pub fn two_factor_accounts(accounts: &TwoFactorAccounts) -> Evaluation {
    let kind = accounts.kind;
    let label = format!("{}s read", kind.label());
    let listings = [
        (EVERY_ACCOUNT, &accounts.all),
        (WITHOUT_TWO_FACTOR, &accounts.disabled),
        (INSECURE_TWO_FACTOR, &accounts.insecure),
    ];
    let failed: Vec<(&str, Gap)> = listings
        .iter()
        .filter_map(|(filter, source)| source.as_ref().err().map(|gap| (*filter, *gap)))
        .collect();
    let (Ok(all), Ok(disabled), Ok(insecure)) =
        (&accounts.all, &accounts.disabled, &accounts.insecure)
    else {
        let mut gaps: Vec<Gap> = Vec::new();
        for (_, gap) in &failed {
            if !gaps.contains(gap) {
                gaps.push(*gap);
            }
        }
        // One fact when nothing was read for one reason; otherwise one per listing not read.
        let facts = match (failed.len() == listings.len(), gaps.as_slice()) {
            (true, [gap]) => vec![fact(
                &format!("{}-listing", kind.key()),
                &label,
                unread(gap),
            )],
            _ => failed
                .iter()
                .map(|(filter, gap)| {
                    fact(
                        &format!("{}-listing-{filter}", kind.key()),
                        &format!("{label}, filter {filter}"),
                        unread(gap),
                    )
                })
                .collect(),
        };
        return Evaluation {
            outcome: Outcome::InsufficientEvidence,
            gaps,
            facts,
            named: None,
        };
    };
    let all = by_id(all);
    let filtered = [
        (WITHOUT_TWO_FACTOR, by_id(disabled)),
        (INSECURE_TWO_FACTOR, by_id(insecure)),
    ];
    let unlisted: Vec<&str> = filtered
        .iter()
        .filter(|(_, listed)| listed.keys().any(|id| !all.contains_key(id)))
        .map(|(filter, _)| *filter)
        .collect();
    let ignored: Vec<&str> = filtered
        .iter()
        .filter(|(_, listed)| !all.is_empty() && all.keys().all(|id| listed.contains_key(id)))
        .map(|(filter, _)| *filter)
        .collect();
    if !unlisted.is_empty() || !ignored.is_empty() {
        let mut facts = vec![fact(
            &format!("{}-listing", kind.key()),
            &label,
            format!("{} {}.", all.len(), kind.noun(all.len())),
        )];
        if !unlisted.is_empty() {
            facts.push(fact(
                &format!("{}-filter-inconsistent", kind.key()),
                "Listings disagree",
                format!(
                    "The {} filter returned {} the unfiltered listing did not, so the organization changed while it was read.",
                    unlisted.join(" and "),
                    kind.noun(2)
                ),
            ));
        } else {
            facts.push(fact(
                &format!("{}-filter-ignored", kind.key()),
                "Filter not applied",
                format!(
                    "The {} filter returned every one of the {} {}, so GitHub may not have applied it.",
                    ignored.join(" and "),
                    all.len(),
                    kind.noun(all.len())
                ),
            ));
        }
        return Evaluation {
            outcome: Outcome::InsufficientEvidence,
            gaps: vec![Gap::because(CoverageReason::SourceUnavailable)],
            facts,
            named: None,
        };
    }
    let [(_, disabled), (_, insecure)] = &filtered;
    let mut facts = vec![fact(
        &format!("{}-listing", kind.key()),
        &label,
        format!(
            "{} {}; {} without two-factor authentication; {} with only an insecure method.",
            all.len(),
            kind.noun(all.len()),
            disabled.len(),
            insecure.len()
        ),
    )];
    for (filter, listed, description) in [
        (
            WITHOUT_TWO_FACTOR,
            disabled,
            "without two-factor authentication",
        ),
        (
            INSECURE_TWO_FACTOR,
            insecure,
            "with only an insecure two-factor method",
        ),
    ] {
        for account in listed.values() {
            facts.push(fact(
                &format!("{}-{filter}-{}", kind.key(), account.id),
                &format!("{} {description}", kind.label()),
                format!(
                    "{} (ID {}){NAMED_FILTER}{filter} filter.",
                    account.login, account.id
                ),
            ));
        }
    }
    let named = disabled.len() + insecure.len();
    Evaluation {
        outcome: if named == 0 {
            Outcome::Passed
        } else {
            Outcome::Failed
        },
        gaps: Vec::new(),
        facts,
        named: Some((kind, named)),
    }
}

/// Every repository rule's evaluation, in [`super::rules::REPOSITORY_RULES`] order.
pub fn repository(facts: &RepositoryFacts) -> [Evaluation; 9] {
    [
        branch_protected(facts),
        approving_reviews(facts),
        stale_approvals(facts),
        force_push_and_deletion(facts),
        status_checks(facts),
        code_owner_review(facts),
        dependabot_alerts(facts),
        secret_scanning(facts),
        code_scanning(facts),
    ]
}

/// The evaluation of every repository rule when the repository itself could not be read.
pub fn unreadable(gap: Gap) -> Evaluation {
    Evaluation {
        outcome: Outcome::InsufficientEvidence,
        gaps: vec![gap],
        facts: vec![fact("repository", "Repository", unread(&gap))],
        named: None,
    }
}

/// The evaluation of an organization rule when the organization could not be read in time.
pub fn organization_unreadable(gap: Gap) -> Evaluation {
    Evaluation {
        outcome: Outcome::InsufficientEvidence,
        gaps: vec![gap],
        facts: vec![fact("organization", "Organization", unread(&gap))],
        named: None,
    }
}
