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
        CheckResult, CoverageReason, Observation, Outcome, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

/// The longest GitHub username allowed: at most 39 characters.
/// https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication
const LOGIN_MAX: usize = 39;

/// Whether `name` can be a GitHub username: 1 to 39 ASCII alphanumeric characters, hyphens or
/// underscores (for Enterprise Managed Users shortcodes), not beginning or ending with `-` or `_`.
fn github_login(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= LOGIN_MAX
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.starts_with('_')
        && !name.ends_with('_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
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
    /// Additional unapproved owners omitted from `owners` only when an extraordinarily large owner
    /// list would exceed the portable export size bound; 0 whenever the full list fits or when
    /// `listed` is false.
    #[serde(default)]
    omitted_unapproved: usize,
}

impl OwnersInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        if !self.listed {
            return self.listed_count == 0
                && self.owners.is_empty()
                && self.omitted_unapproved == 0;
        }
        let valid_owners = self.owners.iter().all(|login| is_normalized_login(login))
            && self.owners.windows(2).all(|pair| pair[0] < pair[1]);
        let counts_match = self
            .owners
            .len()
            .checked_add(self.omitted_unapproved)
            .is_some_and(|total| total == self.listed_count);
        if !valid_owners || !counts_match {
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

/// Keeps every recorded owner login in `OwnersInputs` whenever the export fits within
/// `portable::MAX_BYTES`. Only if an extraordinarily large unapproved owner list would exceed that
/// bound does it move overflow unapproved logins into `omitted_unapproved` while preserving every
/// approved owner and at least one unapproved owner so replay still proves failure.
fn fit_inputs(
    workspace: &str,
    inputs: OwnersInputs,
    approved: Option<&[String]>,
    check: impl Fn(&OwnersInputs) -> CheckResult,
) -> OwnersInputs {
    if portable::fits(workspace, &check(&inputs)) {
        return inputs;
    }
    let Some(approved) = approved else {
        return inputs;
    };
    let (approved_owners, unapproved_owners): (Vec<String>, Vec<String>) = inputs
        .owners
        .iter()
        .cloned()
        .partition(|owner| is_approved(approved, owner));
    if unapproved_owners.is_empty() {
        return inputs;
    }
    let candidate = |keep_unapproved: usize| -> OwnersInputs {
        let mut kept = approved_owners.clone();
        kept.extend(unapproved_owners[..keep_unapproved].iter().cloned());
        kept.sort();
        OwnersInputs {
            listed: true,
            listed_count: inputs.listed_count,
            owners: kept,
            omitted_unapproved: unapproved_owners.len() - keep_unapproved,
        }
    };
    let mut low = 1usize;
    let mut high = unapproved_owners.len();
    if !portable::fits(workspace, &check(&candidate(low))) {
        return candidate(low);
    }
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if portable::fits(workspace, &check(&candidate(mid))) {
            low = mid;
        } else {
            high = mid;
        }
    }
    candidate(low)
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
    let mut waiting_for_setting = false;

    let inputs = match owners {
        Err(gap) => {
            gaps.push(*gap);
            detail.push(fact("owners-listing", "Organization owners", unread(gap)));
            OwnersInputs {
                listed: false,
                listed_count: 0,
                owners: Vec::new(),
                omitted_unapproved: 0,
            }
        }
        Ok(accounts) => match prepare(accounts) {
            None => {
                gaps.push(Gap::because(CoverageReason::SourceUnavailable));
                detail.push(fact(
                    "owners-listing",
                    "Organization owners",
                    "Not read: GitHub returned an invalid or inconsistent owner entry.".to_owned(),
                ));
                OwnersInputs {
                    listed: false,
                    listed_count: 0,
                    owners: Vec::new(),
                    omitted_unapproved: 0,
                }
            }
            Some(listed_owners) if listed_owners.is_empty() => {
                gaps.push(Gap::answered(
                    CoverageReason::SourceUnavailable,
                    "GitHub returned no organization owners; concealed memberships may hide owners from an installation token",
                ));
                detail.push(fact(
                    "owners-listing",
                    "Organization owners",
                    "GitHub returned 0 organization owners. Every organization has at least one owner, and concealed memberships may hide owners from an installation token, so this listing cannot confirm ownership.".to_owned(),
                ));
                OwnersInputs {
                    listed: true,
                    listed_count: 0,
                    owners: Vec::new(),
                    omitted_unapproved: 0,
                }
            }
            Some(listed_owners) => {
                let total = listed_owners.len();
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
                        for owner in unapproved {
                            named.push(fact(
                                format!("unapproved-owner-{}", owner.id),
                                "Unapproved organization owner",
                                format!(
                                    "{} (ID {}) is not on the approved organization owners list.",
                                    owner.display, owner.id
                                ),
                            ));
                        }
                        for owner in ok {
                            named.push(fact(
                                format!("approved-owner-{}", owner.id),
                                "Approved organization owner",
                                format!(
                                    "{} (ID {}) is on the approved organization owners list.",
                                    owner.display, owner.id
                                ),
                            ));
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
                    }
                }
                OwnersInputs {
                    listed: true,
                    listed_count: total,
                    owners: listed_owners.into_iter().map(|owner| owner.login).collect(),
                    omitted_unapproved: 0,
                }
            }
        },
    };

    let decided = outcome(&inputs, settings).unwrap_or(Outcome::InsufficientEvidence);
    let listed_total = inputs.listed_count;

    let build = |judged: &serde_json::Value, kept: usize| -> CheckResult {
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
            result = result.undecided(vec![Observation {
                key: "setting-missing".to_owned(),
                label: "Setting not set".to_owned(),
                detail: format!(
                    "{} is not set, and the verdict depends on it: {listed_total} organization {} listed. Set it on this test's page.",
                    APPROVED_OWNERS.label,
                    owner_noun(listed_total)
                ),
                source: "Open Compliance test settings".to_owned(),
                observed_at: finished_at,
            }]);
        }
        result
            .with_judged(judged.clone())
            .with_settings(settings.clone())
    };

    let judged_inputs = fit_inputs(workspace, inputs, approved.as_deref(), |candidate| {
        build(&serde_json::to_value(candidate).unwrap_or_default(), 0)
    });
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();
    run::fitting(workspace, named.len(), |kept| build(&judged, kept))
}
