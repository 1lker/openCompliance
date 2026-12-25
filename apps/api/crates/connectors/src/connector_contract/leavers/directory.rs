//! The leaver test of a workforce directory, such as Okta or Microsoft Entra ID: every person who
//! left has no account there, or a closed one, once the grace days after their end date passed.
//!
//! The connector lists its accounts and says how it words a closed one. Everything it did not read
//! in full, or that the directory did not state, leaves the result undecided and never passed.

use std::collections::BTreeSet;

use chrono::NaiveDate;

use super::{
    Account as Matched, EvaluatedLeaver, LEAVER_GRACE_DAYS_KEY, LeaverInputs, Standing, day,
    evaluate_with_conflicts, fit_within_export, grace_days, leaver_key, missing_roster_gap,
    missing_roster_reason, nobody_left_fact, normalize_email, roster_fact, unlisted_conflicts_fact,
    unlisted_leavers_fact,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, Coverage, CoverageReason, CoverageState, FailingResource,
        Observation, Outcome, portable,
    },
    hr_roster::{LatestRef, conflict_observations},
    test_settings::Settings,
};

/// One account of the directory, as the test needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryAccount {
    pub id: String,
    /// The sign-in name, or the ID when the directory gave none.
    pub name: String,
    /// Every address that reaches the account.
    pub emails: Vec<String>,
    /// Whether the directory left out an address field, so another address may reach the account.
    pub address_unstated: bool,
    /// Whether nobody can use the account; `None` when the directory did not say so in a way this
    /// release knows.
    pub closed: Option<bool>,
    /// The state as the directory words it.
    pub state: String,
}

impl Matched for DirectoryAccount {
    type Inactive = ();

    fn id(&self) -> &str {
        &self.id
    }

    fn emails(&self) -> impl Iterator<Item = &str> {
        self.emails.iter().map(String::as_str)
    }

    fn inactive(&self) -> Option<()> {
        (self.closed == Some(true)).then_some(())
    }
}

/// Why the directory's accounts could not be read, and what to do about it.
pub struct Unread {
    pub reason: CoverageReason,
    pub detail: String,
}

/// How one connector's leaver test names what it read.
pub struct Directory<'a> {
    pub workspace: &'a str,
    /// The directory, such as `Okta`.
    pub name: &'static str,
    /// Where the accounts were read from.
    pub source: &'static str,
    /// What a closed account is called, such as `suspended`.
    pub closed: &'static str,
    /// What the listing leaves out, said beside "no account"; empty when it leaves out nothing.
    pub not_listed: &'static str,
    /// The start of a failing resource's ID, before the account's own.
    pub resource: &'static str,
    /// The run without its coverage.
    pub collection: &'a dyn Fn(Coverage) -> Collection,
}

/// Accounts with each address left on one closed account at most, and on none when an account
/// that can be used has it: an old closed account never hides the one in use.
fn without_replaced(accounts: Vec<DirectoryAccount>) -> Vec<DirectoryAccount> {
    let (closed, mut kept): (Vec<_>, Vec<_>) = accounts
        .into_iter()
        .partition(|account| account.closed == Some(true));
    let mut held: BTreeSet<String> = kept
        .iter()
        .flat_map(|account| account.emails.iter().map(|email| normalize_email(email)))
        .collect();
    for mut account in closed {
        let own: BTreeSet<String> = account
            .emails
            .iter()
            .map(|email| normalize_email(email))
            .filter(|email| !held.contains(email))
            .collect();
        held.extend(own.iter().cloned());
        account.emails = own.into_iter().collect();
        kept.push(account);
    }
    kept
}

impl Directory<'_> {
    fn finished_at(&self) -> chrono::DateTime<chrono::Utc> {
        (self.collection)(Coverage::complete()).run.finished_at
    }

    fn fact(&self, key: &str, label: &str, detail: String, source: String) -> Observation {
        Observation {
            key: key.to_owned(),
            label: label.to_owned(),
            detail,
            source,
            observed_at: self.finished_at(),
        }
    }

    /// A result that judged nobody: insufficient evidence, and why.
    fn not_judged(
        &self,
        reason: CoverageReason,
        gap: Observation,
        roster: LatestRef<'_>,
        settings: &Settings,
    ) -> CheckResult {
        let mut facts = vec![gap];
        facts.extend(
            roster
                .single()
                .map(|recorded| roster_fact(recorded, self.finished_at())),
        );
        CheckResult::new(
            (self.collection)(Coverage::interrupted(false, reason)),
            Outcome::InsufficientEvidence,
            facts,
            format!(
                "The {} accounts of the people who left could not be judged.",
                self.name
            ),
        )
        .with_judged(serde_json::to_value(LeaverInputs::default()).unwrap_or_default())
        .with_settings(settings.clone())
    }

    fn leaver(
        &self,
        source: &str,
        grace: Option<u32>,
        today: NaiveDate,
        leaver: &EvaluatedLeaver<'_, '_, DirectoryAccount, ()>,
    ) -> Observation {
        let (person, directory) = (leaver.person, self.name);
        let name = person.work_email.as_deref().unwrap_or("A person");
        let left = person.end_date.map_or_else(
            || "with no end date recorded".to_owned(),
            |end| format!("on {}", day(end)),
        );
        let account = leaver.account.map_or_else(
            || format!("Their {directory} account"),
            |account| {
                format!(
                    "Their {directory} account {} ({})",
                    account.name, account.state
                )
            },
        );
        let (label, detail) = match leaver.standing {
            Standing::ActiveAfterGrace => (
                "Account still open",
                format!(
                    "{name} left {left}. {account} is still open {} days after the end date, past the {} grace days.",
                    person.end_date.map_or(0, |end| (today - end).num_days()),
                    grace.unwrap_or_default(),
                ),
            ),
            Standing::NoAccount => (
                "No account",
                format!(
                    "{name} left {left}. No account in the {directory} list has this address.{}",
                    self.not_listed
                ),
            ),
            Standing::Inactive(()) => (
                "Account closed",
                format!("{name} left {left}. {account} is {}.", self.closed),
            ),
            Standing::NotDue => (
                "Not due yet",
                format!(
                    "{name} left {left}. {account} is still open; the end date plus the grace days has not passed."
                ),
            ),
            Standing::GraceNotSet => (
                "Undecided",
                format!(
                    "{name} left {left}. {account} is still open, and the leaver grace days are not set."
                ),
            ),
            Standing::NoEndDate => (
                "Undecided",
                format!("{name} is recorded as having left {left}. {account} is still open."),
            ),
            Standing::NoWorkEmail => (
                "Undecided",
                format!(
                    "A person recorded as having left {left} has no work email in {source}, so no {directory} account can be matched to them."
                ),
            ),
            Standing::Ambiguous => (
                "Undecided",
                format!(
                    "{name} left {left}. More than one open {directory} account has this address, or more than one person on the roster reaches the account."
                ),
            ),
        };
        self.fact(
            &leaver_key(leaver.standing.order(), &person.id),
            label,
            detail,
            leaver.account.map_or_else(
                || format!("{source} person {}", person.id),
                |account| {
                    format!(
                        "{source} person {}; {}, account {}",
                        person.id, self.source, account.id
                    )
                },
            ),
        )
    }

    /// The test over the accounts of one run and the workspace's people roster, judged on the day
    /// the run finished. Each person who left is one observation, failures first; those that do
    /// not fit in one export are counted.
    pub fn result<'r>(
        &self,
        accounts: Result<Vec<DirectoryAccount>, Unread>,
        roster: impl Into<LatestRef<'r>>,
        settings: &Settings,
    ) -> CheckResult {
        let roster = roster.into();
        let (directory, finished_at) = (self.name, self.finished_at());
        let gap = |key: &str, detail: String| {
            self.fact(key, "Evidence gap", detail, self.source.to_owned())
        };
        let accounts = accounts.and_then(|accounts| {
            if accounts.is_empty() {
                return Err(Unread {
                    reason: CoverageReason::SourceUnavailable,
                    detail: format!(
                        "{directory} listed no account, so no person who left can be matched to one."
                    ),
                });
            }
            let unstated = accounts
                .iter()
                .filter(|account| account.closed.is_none())
                .count();
            if unstated > 0 {
                return Err(Unread {
                    reason: CoverageReason::NotStated,
                    detail: format!(
                        "{directory} did not say in a way this check knows whether {unstated} of its accounts can be used, so no person who left is judged."
                    ),
                });
            }
            Ok(accounts)
        });
        let accounts = match accounts {
            Ok(accounts) => without_replaced(accounts),
            Err(unread) => {
                return self.not_judged(
                    unread.reason,
                    gap("evidence-gap", unread.detail),
                    roster,
                    settings,
                );
            }
        };
        let Some(recorded) = roster.single().filter(|recorded| recorded.roster.complete) else {
            return self.not_judged(
                missing_roster_reason(roster),
                missing_roster_gap(roster, finished_at),
                roster,
                settings,
            );
        };
        let people = &recorded.roster;
        let source = recorded.source_label();
        let grace = grace_days(settings);
        let today = finished_at.date_naive();
        let evaluation =
            evaluate_with_conflicts(&accounts, &people.people, &people.conflicts, grace, today);
        let count = |standing: Standing<()>| evaluation.count(|found| found == standing);
        let total = evaluation.leavers.len();
        let conflicts = people.conflicts.len();
        let undecided = evaluation.count(Standing::undecided);
        let waiting = count(Standing::GraceNotSet);
        let failing = count(Standing::ActiveAfterGrace);
        let unmatchable = accounts
            .iter()
            .filter(|account| {
                account.closed == Some(false)
                    && (account.emails.is_empty() || account.address_unstated)
            })
            .count();

        let mut coverage = Coverage::complete();
        if waiting > 0 {
            coverage = coverage.and(true, CoverageReason::SettingNotSet);
        }
        if unmatchable > 0 {
            coverage = coverage.and(true, CoverageReason::NotStated);
        }
        let outcome = if evaluation.outcome != Outcome::Failed && conflicts > 0 {
            Outcome::InsufficientEvidence
        } else {
            evaluation.outcome
        };

        let mut summary = format!(
            "{} of {total} people who left were judged. No account: {}. Closed account: {}. Account still open after the grace days: {failing}. Not due yet: {}. Undecided: {undecided}.",
            evaluation.count(Standing::passes) + failing,
            count(Standing::NoAccount),
            count(Standing::Inactive(())),
            count(Standing::NotDue),
        );
        if conflicts > 0 {
            summary.push_str(&format!(" Conflicting HR records: {conflicts}."));
        }
        let mut facts = vec![
            roster_fact(recorded, finished_at),
            self.fact(
                "summary",
                "People who left",
                summary,
                format!("{} and the {source} people roster", self.source),
            ),
        ];
        if waiting > 0 {
            facts.push(self.fact(
                "evidence-gap-grace-days",
                "Evidence gap",
                format!(
                    "Leaver grace days is not set, so people who left and whose {directory} account is still open after the end date are not judged ({waiting}). Set it on this test's page and run the check again."
                ),
                "Open Compliance test settings".to_owned(),
            ));
        }
        if unmatchable > 0 {
            facts.push(gap(
                "evidence-gap-addresses",
                format!(
                    "Open {directory} accounts without an address, or with an address {directory} left out, which cannot be matched to a person: {unmatchable}."
                ),
            ));
        }
        if total == 0 && conflicts == 0 {
            facts.push(nobody_left_fact(&source, finished_at));
        }
        let conflict_facts = conflict_observations(&people.conflicts, finished_at);
        let inputs = serde_json::to_value(LeaverInputs::of_with_conflicts(&evaluation, conflicts))
            .unwrap_or_default();
        // An exception may only cover a list that is whole.
        let resources = (coverage.state() == CoverageState::Complete
            && undecided == 0
            && conflicts == 0)
            .then(|| {
                evaluation.leavers[..failing]
                    .iter()
                    .filter_map(|leaver| leaver.account)
                    .map(|account| {
                        FailingResource::new(
                            format!("{}/{}", self.resource, account.id),
                            account.name.clone(),
                        )
                    })
                    .collect()
            });
        let result = fit_within_export(self.workspace, total + conflict_facts.len(), |kept| {
            // Failures first, then the conflicts, then everyone else.
            let kept_failing = kept.min(failing);
            let kept_conflicts = (kept - kept_failing).min(conflict_facts.len());
            let kept_leavers = kept - kept_conflicts;
            let mut observations = facts.clone();
            observations.extend(conflict_facts[..kept_conflicts].iter().cloned());
            if kept_conflicts < conflict_facts.len() {
                observations.push(unlisted_conflicts_fact(
                    conflict_facts.len() - kept_conflicts,
                    finished_at,
                ));
            }
            observations.extend(evaluation.leavers[..kept_leavers].iter().map(|leaver| {
                let person_source = leaver.person.source_label(recorded.provider);
                self.leaver(&person_source, grace, today, leaver)
            }));
            if kept_leavers < total {
                observations.push(unlisted_leavers_fact(
                    total - kept_leavers,
                    &source,
                    finished_at,
                ));
            }
            CheckResult::new(
                (self.collection)(coverage.clone()),
                outcome,
                observations,
                format!(
                    "{directory} accounts of the {total} people who left, from the {source} roster."
                ),
            )
            .with_blocking_settings((waiting > 0).then_some(LEAVER_GRACE_DAYS_KEY))
            .with_judged(inputs.clone())
            .with_settings(settings.clone())
        });
        portable::without_unfit_resources(self.workspace, result.with_failing_resources(resources))
    }
}
