//! Whether every GitHub organization owner is on the operator's approved owner list.
//!
//! Organization owners (`GET /orgs/{org}/members?role=admin`) are compared case-insensitively
//! against the operator's approved owners list (`approved_owners`). The list is specific to the
//! organization, so it has no default: while unset, the test records insufficient evidence and
//! names the setting it waits for.
//!
//! Because every GitHub organization has at least one owner and GitHub's members documentation
//! does not state whether an installation token sees concealed members, an empty owner listing
//! (`0` owners) is never a pass and records insufficient evidence. An approved list explicitly
//! confirmed empty (`State::None`) fails whenever one or more owners are listed.
//!
//! Each result records the normalized owner logins it judged and the settings it judged with, so
//! offline replay evaluates strictly from recorded evidence and recorded settings without reading
//! live settings.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{
    evaluate::{Account, Evaluation, Gap, Source, unread},
    rules::ORGANIZATION_OWNERS,
    run,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, FailingResource, Observation, Outcome, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

/// The longest GitHub username allowed: at most 39 characters (including `_shortcode` for
/// Enterprise Managed Users).
/// https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication
const LOGIN_MAX: usize = 39;

/// Whether `name` can be a GitHub username under GitHub's standard and Enterprise Managed Users
/// rules: 1 to 39 ASCII characters, alphanumeric or single hyphens (not beginning or ending with
/// `-`, no consecutive `--`), optionally followed by `_` and an alphanumeric Enterprise Managed
/// Users suffix (such as `<user>_<shortcode>` or `<shortcode>_admin`).
/// https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication
/// https://docs.github.com/en/enterprise-cloud@latest/admin/concepts/identity-and-access-management/enterprise-managed-users
pub(super) fn github_login(name: &str) -> bool {
    if name.is_empty() || name.len() > LOGIN_MAX {
        return false;
    }
    let standard = |part: &str| {
        !part.is_empty()
            && !part.starts_with('-')
            && !part.ends_with('-')
            && !part.contains("--")
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    match name.split_once('_') {
        None => standard(name),
        Some((base, suffix)) => {
            standard(base)
                && !suffix.is_empty()
                && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
        }
    }
}

fn normalize_login(login: &str) -> Option<String> {
    let trimmed = login.trim();
    github_login(trimmed).then(|| trimmed.to_ascii_lowercase())
}

fn is_normalized_login(login: &str) -> bool {
    github_login(login) && !login.bytes().any(|byte| byte.is_ascii_uppercase())
}

/// The GitHub usernames approved to hold the organization owner role. Specific to the
/// organization, so it has no default.
pub const APPROVED_OWNERS: Parameter = Parameter {
    key: "approved_owners",
    label: "Approved organization owners",
    description: "GitHub usernames approved to hold the organization owner role. Any owner not on the list fails.",
    kind: Kind::Names,
    default: None,
    valid_name: github_login,
    name_hint: "GitHub username, such as octocat",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ORGANIZATION_OWNERS.id,
    parameters: &[APPROVED_OWNERS],
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: ORGANIZATION_OWNERS,
    resource_scope: "The organization the GitHub App is installed on.",
    how_to_fix: "Change unapproved owners to regular members in the organization's People settings, or add approved owner usernames on this test's page. When evidence is insufficient, accept the Members (read) permission for the GitHub App and set the approved owners list on this test's page.",
    versions: &[RuleVersion {
        version: ORGANIZATION_OWNERS.version,
        why_it_matters: Some(
            "An unexpected owner can change access to every repository in the organization.",
        ),
        checks: "Organization members holding the owner (admin) role, read through every page with Members (read), compared without regard to case against the approved organization owners list set on this test's page. GitHub's members documentation states that concealed members are returned when the caller is an organization member and does not state whether a GitHub App installation token sees concealed members.",
        passes_when: "The owner listing was read in full, returned at least one owner, the approved owners list is set, and every returned owner username is on the approved list.",
        fails_when: "The owner listing was read in full, returned at least one owner, the approved owners list is set or confirmed empty, and at least one returned owner is not on the approved list.",
        insufficient_when: "The owner listing could not be read in full, for example because the GitHub App has not been granted Members (read), credentials were rejected, GitHub limited requests or a page did not arrive; GitHub returned no owners (concealed memberships may hide owners from an installation token); or the approved owners list is not set.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: ORGANIZATION_OWNERS.id,
    rule_version: ORGANIZATION_OWNERS.version,
    judge,
};

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// What the organization owners rule judged, recorded in canonical normalized form so offline
/// replay evaluates strictly from recorded evidence and recorded settings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnersInputs {
    /// Whether `GET /orgs/{org}/members?role=admin` was read through every page with valid entries.
    listed: bool,
    /// Total distinct organization owners returned when `listed` is true; 0 otherwise.
    listed_count: usize,
    /// Distinct normalized (trimmed, ASCII-lowercased), strictly sorted owner logins recorded for
    /// replay. Empty when `listed` is false.
    owners: Vec<String>,
    /// Additional unapproved owners omitted from `owners` when a large owner list would exceed the
    /// portable export size bound while `approved_owners` is set; 0 whenever the full list fits,
    /// `approved_owners` is unset, or `listed` is false.
    #[serde(default, skip_serializing_if = "is_zero")]
    omitted_unapproved: usize,
    /// Additional owners omitted from `owners` when a large owner list would exceed the portable
    /// export size bound while `approved_owners` is unset; 0 whenever the full list fits,
    /// `approved_owners` is set, or `listed` is false.
    #[serde(default, skip_serializing_if = "is_zero")]
    omitted_unset: usize,
}

impl OwnersInputs {
    fn empty() -> Self {
        Self {
            listed: false,
            listed_count: 0,
            owners: Vec::new(),
            omitted_unapproved: 0,
            omitted_unset: 0,
        }
    }

    fn consistent(&self, settings: &Settings) -> bool {
        if !self.listed {
            return self.listed_count == 0
                && self.owners.is_empty()
                && self.omitted_unapproved == 0
                && self.omitted_unset == 0;
        }
        let valid_owners = self.owners.iter().all(|login| is_normalized_login(login))
            && self.owners.windows(2).all(|pair| pair[0] < pair[1]);
        let counts_match = self
            .owners
            .len()
            .checked_add(self.omitted_unapproved)
            .and_then(|sum| sum.checked_add(self.omitted_unset))
            .is_some_and(|total| total == self.listed_count);
        if !valid_owners || !counts_match {
            return false;
        }
        if self.omitted_unapproved > 0 && self.omitted_unset > 0 {
            return false;
        }
        if self.omitted_unapproved > 0 {
            let Some(approved) = settings.names(APPROVED_OWNERS.key) else {
                return false;
            };
            if !self
                .owners
                .iter()
                .any(|owner| !is_approved(&approved, owner))
            {
                return false;
            }
        }
        if self.omitted_unset > 0
            && (settings.names(APPROVED_OWNERS.key).is_some() || self.owners.is_empty())
        {
            return false;
        }
        true
    }
}

/// Whether `login` appears on `approved`; GitHub usernames do not depend on case.
fn is_approved(approved: &[String], login: &str) -> bool {
    approved
        .iter()
        .any(|name| name.trim().eq_ignore_ascii_case(login))
}

fn outcome(inputs: &OwnersInputs, settings: &Settings) -> Option<Outcome> {
    if !inputs.listed || inputs.listed_count == 0 {
        return Some(Outcome::InsufficientEvidence);
    }
    let Some(approved) = settings.names(APPROVED_OWNERS.key) else {
        return Some(Outcome::InsufficientEvidence);
    };
    if inputs.omitted_unset > 0 {
        return None;
    }
    let listed_unapproved = inputs
        .owners
        .iter()
        .filter(|owner| !is_approved(&approved, owner))
        .count();
    let _listed_approved = inputs.owners.len().checked_sub(listed_unapproved)?;
    let total_unapproved = listed_unapproved.checked_add(inputs.omitted_unapproved)?;
    if total_unapproved > inputs.listed_count {
        return None;
    }
    Some(if total_unapproved > 0 {
        Outcome::Failed
    } else {
        Outcome::Passed
    })
}

/// Replays a recorded result only when its settings conform to [`APPROVED_OWNERS`] and its
/// recorded owner inputs are normalized, strictly sorted, and arithmetically consistent.
fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs: OwnersInputs = serde_json::from_value(judged.judged.clone()).ok()?;
    if !inputs.consistent(&judged.settings) {
        return None;
    }
    outcome(&inputs, &judged.settings)
}

struct NormalizedOwner {
    id: u64,
    display: String,
    login: String,
}

/// Deduplicates accounts by immutable ID (first answer stands when an account shifts across
/// pages), validates each ID and GitHub login, checks normalized logins are unique across distinct
/// IDs, and sorts deterministically by `(login, id)`.
fn prepare(accounts: &[Account]) -> Option<Vec<NormalizedOwner>> {
    let mut by_id: BTreeMap<u64, (&str, String)> = BTreeMap::new();
    for account in accounts {
        if account.id == 0 {
            return None;
        }
        let trimmed = account.login.trim();
        let login = normalize_login(trimmed)?;
        by_id.entry(account.id).or_insert((trimmed, login));
    }
    let mut seen_logins = BTreeSet::new();
    let mut owners = Vec::with_capacity(by_id.len());
    for (id, (display, login)) in by_id {
        if !seen_logins.insert(login.clone()) {
            return None;
        }
        owners.push(NormalizedOwner {
            id,
            display: display.to_owned(),
            login,
        });
    }
    owners.sort_by(|a, b| a.login.cmp(&b.login).then_with(|| a.id.cmp(&b.id)));
    Some(owners)
}

fn owner_noun(count: usize) -> &'static str {
    if count == 1 { "owner" } else { "owners" }
}

fn fact(key: impl Into<String>, label: &str, detail: String) -> (String, String, String) {
    (key.into(), label.to_owned(), detail)
}

fn left_out(count: usize) -> (String, String, String) {
    fact(
        "owners-not-listed",
        "Not listed",
        format!(
            "{count} more organization {} are counted above and not listed here.",
            owner_noun(count)
        ),
    )
}

/// How `OwnersInputs` trims in lockstep with listed owner observations when a large owner list
/// would exceed `portable::MAX_BYTES`, following `google_directory`'s largest-fitting-prefix rule.
enum InputsSource {
    Fixed(OwnersInputs),
    Approved {
        listed_count: usize,
        all_logins: Vec<String>,
        approved_logins: Vec<String>,
        unapproved_logins: Vec<String>,
    },
    Unset {
        listed_count: usize,
        all_logins: Vec<String>,
    },
}

impl InputsSource {
    fn full(&self) -> OwnersInputs {
        match self {
            Self::Fixed(inputs) => inputs.clone(),
            Self::Approved {
                listed_count,
                all_logins,
                ..
            }
            | Self::Unset {
                listed_count,
                all_logins,
            } => OwnersInputs {
                listed: true,
                listed_count: *listed_count,
                owners: all_logins.clone(),
                omitted_unapproved: 0,
                omitted_unset: 0,
            },
        }
    }

    /// Trims `OwnersInputs` in lockstep with keeping the first `kept` observations (which list
    /// unapproved owners first when `approved_owners` is set). Always keeps every approved owner
    /// and at least one unapproved/unset owner login so offline replay still proves the verdict.
    fn keeping(&self, kept: usize) -> OwnersInputs {
        match self {
            Self::Fixed(inputs) => inputs.clone(),
            Self::Approved {
                listed_count,
                all_logins,
                approved_logins,
                unapproved_logins,
            } => {
                if unapproved_logins.is_empty() || kept >= unapproved_logins.len() {
                    return OwnersInputs {
                        listed: true,
                        listed_count: *listed_count,
                        owners: all_logins.clone(),
                        omitted_unapproved: 0,
                        omitted_unset: 0,
                    };
                }
                let keep_unapproved = kept.max(1);
                let mut owners = Vec::with_capacity(approved_logins.len() + keep_unapproved);
                owners.extend(approved_logins.iter().cloned());
                owners.extend(unapproved_logins[..keep_unapproved].iter().cloned());
                owners.sort();
                OwnersInputs {
                    listed: true,
                    listed_count: *listed_count,
                    owners,
                    omitted_unapproved: unapproved_logins.len() - keep_unapproved,
                    omitted_unset: 0,
                }
            }
            Self::Unset {
                listed_count,
                all_logins,
            } => {
                if kept >= all_logins.len() {
                    return OwnersInputs {
                        listed: true,
                        listed_count: *listed_count,
                        owners: all_logins.clone(),
                        omitted_unapproved: 0,
                        omitted_unset: 0,
                    };
                }
                let keep_logins = kept.max(1);
                OwnersInputs {
                    listed: true,
                    listed_count: *listed_count,
                    owners: all_logins[..keep_logins].to_vec(),
                    omitted_unapproved: 0,
                    omitted_unset: all_logins.len() - keep_logins,
                }
            }
        }
    }
}

/// Insufficient-evidence fallback when even the smallest trimmed form cannot fit in one portable
/// export, matching `google_directory::export_too_large`.
fn export_too_large(
    workspace: &str,
    target: Target,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let base = run::result(
        workspace,
        ORGANIZATION_OWNERS,
        target,
        Evaluation {
            outcome: Outcome::InsufficientEvidence,
            gaps: vec![Gap::because(CoverageReason::SourceUnavailable)],
            facts: vec![fact(
                "evidence-gap-export-size",
                "Evidence gap",
                "The check record could not fit in one portable export even after omitting every optional list, so the check could not be judged for offline replay.".to_owned(),
            )],
            named: None,
        },
        started_at,
        finished_at,
    )
    .with_judged(serde_json::to_value(OwnersInputs::empty()).unwrap_or_default());
    if settings.conforms(PARAMETERS.parameters) {
        let with_recorded = base.clone().with_settings(settings.clone());
        if portable::fits(workspace, &with_recorded) {
            return with_recorded;
        }
    }
    base.with_settings(Settings::defaults(PARAMETERS.parameters))
}

/// The rule's result on the installation's organization, judged with `settings` and recorded with
/// its normalized inputs and settings for offline replay.
pub fn result(
    workspace: &str,
    target: Target,
    owners: &Source<Vec<Account>>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let approved = settings.names(APPROVED_OWNERS.key);
    let mut gaps: Vec<Gap> = Vec::new();
    let mut detail: Vec<(String, String, String)> = Vec::new();
    let mut named: Vec<(String, String, String)> = Vec::new();
    let mut failing = Vec::new();
    let mut waiting_for_setting = false;

    let inputs_source = match owners {
        Err(gap) => {
            gaps.push(*gap);
            detail.push(fact("owners-listing", "Organization owners", unread(gap)));
            InputsSource::Fixed(OwnersInputs::empty())
        }
        Ok(accounts) => match prepare(accounts) {
            None => {
                gaps.push(Gap::not_stated("a usable ID and login for every owner"));
                detail.push(fact(
                    "owners-listing",
                    "Organization owners",
                    "Not read: GitHub returned an invalid or inconsistent owner entry.".to_owned(),
                ));
                InputsSource::Fixed(OwnersInputs::empty())
            }
            Some(listed_owners) if listed_owners.is_empty() => {
                gaps.push(Gap::answered(
                    CoverageReason::NotStated,
                    "GitHub returned no organization owners; concealed memberships may hide owners from an installation token",
                ));
                detail.push(fact(
                    "owners-listing",
                    "Organization owners",
                    "GitHub returned 0 organization owners. Every organization has at least one owner, and concealed memberships may hide owners from an installation token, so this listing cannot confirm ownership.".to_owned(),
                ));
                InputsSource::Fixed(OwnersInputs {
                    listed: true,
                    listed_count: 0,
                    owners: Vec::new(),
                    omitted_unapproved: 0,
                    omitted_unset: 0,
                })
            }
            Some(listed_owners) => {
                let total = listed_owners.len();
                let all_logins: Vec<String> = listed_owners
                    .iter()
                    .map(|owner| owner.login.clone())
                    .collect();
                match &approved {
                    Some(approved_names) => {
                        let (unapproved, ok): (Vec<&NormalizedOwner>, Vec<&NormalizedOwner>) =
                            listed_owners
                                .iter()
                                .partition(|owner| !is_approved(approved_names, &owner.login));
                        detail.push(fact(
                            "owners-listing",
                            "Organization owners",
                            format!(
                                "{total} organization {} listed through every page; {} approved, {} unapproved. GitHub's members documentation does not state whether an installation token sees concealed members.",
                                owner_noun(total),
                                ok.len(),
                                unapproved.len()
                            ),
                        ));
                        // List unapproved owners first so export-size fitting always keeps them
                        // ahead of approved owners.
                        for owner in &unapproved {
                            failing.push(FailingResource::new(
                                format!("github-account/{}", owner.id),
                                &owner.display,
                            ));
                            named.push(fact(
                                format!("unapproved-owner-{}", owner.id),
                                "Unapproved organization owner",
                                format!(
                                    "{} (ID {}) is not on the approved organization owners list.",
                                    owner.display, owner.id
                                ),
                            ));
                        }
                        for owner in &ok {
                            named.push(fact(
                                format!("approved-owner-{}", owner.id),
                                "Approved organization owner",
                                format!(
                                    "{} (ID {}) is on the approved organization owners list.",
                                    owner.display, owner.id
                                ),
                            ));
                        }
                        let approved_logins = ok.iter().map(|owner| owner.login.clone()).collect();
                        let unapproved_logins =
                            unapproved.iter().map(|owner| owner.login.clone()).collect();
                        InputsSource::Approved {
                            listed_count: total,
                            all_logins,
                            approved_logins,
                            unapproved_logins,
                        }
                    }
                    None => {
                        waiting_for_setting = true;
                        detail.push(fact(
                            "owners-listing",
                            "Organization owners",
                            format!(
                                "{total} organization {} listed through every page. GitHub's members documentation does not state whether an installation token sees concealed members.",
                                owner_noun(total)
                            ),
                        ));
                        for owner in &listed_owners {
                            named.push(fact(
                                format!("owner-{}", owner.id),
                                "Organization owner",
                                format!(
                                    "{} (ID {}), waiting for {}.",
                                    owner.display, owner.id, APPROVED_OWNERS.label
                                ),
                            ));
                        }
                        InputsSource::Unset {
                            listed_count: total,
                            all_logins,
                        }
                    }
                }
            }
        },
    };

    let failing = (!failing.is_empty()).then_some(failing);
    let full_inputs = inputs_source.full();
    let decided = outcome(&full_inputs, settings).unwrap_or(Outcome::InsufficientEvidence);
    let listed_total = full_inputs.listed_count;

    let build = |kept: usize| -> CheckResult {
        let mut facts = detail.clone();
        facts.extend(named[..kept].iter().cloned());
        if kept < named.len() {
            facts.push(left_out(named.len() - kept));
        }
        let mut result = run::result(
            workspace,
            ORGANIZATION_OWNERS,
            target.clone(),
            Evaluation {
                outcome: decided,
                gaps: gaps.clone(),
                facts,
                named: None,
            },
            started_at,
            finished_at,
        );
        if decided == Outcome::InsufficientEvidence && waiting_for_setting {
            result = result.undecided_for(
                [APPROVED_OWNERS.key],
                vec![Observation {
                    key: "setting-missing".to_owned(),
                    label: "Setting not set".to_owned(),
                    detail: format!(
                        "{} is not set, and the verdict depends on it: {listed_total} organization {} listed. Set it on this test's page.",
                        APPROVED_OWNERS.label,
                        owner_noun(listed_total)
                    ),
                    source: "Open Compliance test settings".to_owned(),
                    observed_at: finished_at,
                }],
            );
        }
        let judged = serde_json::to_value(inputs_source.keeping(kept)).unwrap_or_default();
        result.with_judged(judged).with_settings(settings.clone())
    };

    let with_resources = |result: CheckResult| {
        portable::without_unfit_resources(workspace, result.with_failing_resources(failing))
    };
    let whole = build(named.len());
    if portable::fits(workspace, &whole) {
        return with_resources(whole);
    }
    let smallest = build(0);
    if !portable::fits(workspace, &smallest) {
        return export_too_large(workspace, target, settings, started_at, finished_at);
    }
    let (mut fitting, mut over) = (0usize, named.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &build(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    with_resources(if fitting == 0 {
        smallest
    } else {
        build(fitting)
    })
}
