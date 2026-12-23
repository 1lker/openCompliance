//! The Slack leaver test: every person the people roster records as having left has no Slack
//! account, or a deactivated one, once the operator's grace days after their end date have
//! passed. It reads the workspace member list (`users.list`), `admin.users.list` on an Enterprise
//! organization install, and the roster an HR connector recorded, never an HR system itself, so any
//! HR connector serves it.
//!
//! A person is matched to a Slack account by email, without regard to case, which requires the
//! `users:read.email` scope. An account can only count against one person, so an account that more
//! than one person of the roster reaches, or an email that more than one Slack account holds,
//! decides nothing.
//!
//! The grace days are a test setting ([`LEAVER_GRACE_DAYS`]) the record carries with what the rule
//! judged, so replay judges the record again with the recorded value, never the live one.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate};

use super::{
    client::{AdminUser, SlackError},
    rules::{
        ADMIN_SOURCE, ADMIN_USERS_READ, ENTERPRISE_SCOPES, Reading, SOURCE, USERS_READ,
        USERS_READ_EMAIL, failing_member, reason,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, CoverageState, Observation, Outcome, Provider,
        RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        leavers as shared,
        portable::{self, Judge, Judged},
    },
    hr_roster::Recorded,
    test_settings::{Parameter, RuleParameters, Settings},
};

pub const LEAVERS_DEACTIVATED: RuleIdentity = RuleIdentity {
    id: "slack.leavers-deactivated",
    version: "slack.leavers-deactivated@1",
    provider: Provider::Slack,
    permissions: ENTERPRISE_SCOPES,
    check_prefix: "slack-leavers-deactivated",
    record_addressed: true,
    title: "Slack accounts of people who left are deactivated",
    statement: "Every person the people roster records as having left has no Slack account, or a deactivated one, once the operator's grace days after their end date have passed.",
};

pub const LEAVERS_DEACTIVATED_CATALOG: CatalogRule = CatalogRule {
    rule: LEAVERS_DEACTIVATED,
    resource_scope: "Every person the latest people roster of an HR connector records as having left, and the Slack account in the connected workspace whose email is their work email.",
    how_to_fix: "Deactivate the Slack account of each listed person as part of offboarding. When evidence is insufficient, grant users:read.email (and admin.users:read on an Enterprise organization install) on the Slack app and reconnect, connect an HR system such as Rippling and run it until its roster is read in full, record a work email and an end date for every person who left, set Leaver grace days in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: LEAVERS_DEACTIVATED.version,
        checks: "Lists the workspace members with users.list (users:read, users:read.email) and, on the Enterprise organization install, reads is_active and deactivated_ts from admin.users.list (admin.users:read), along with the latest people roster an HR connector recorded. Matches each person the roster records as having left to the Slack account with their work email, without regard to case. An account that is still active counts against the person once their end date plus the operator's grace days is before the day of the run. When nobody who left is due yet, the result is not applicable.",
        passes_when: "The member listing (and admin.users.list on the Enterprise organization install) and the roster were read in full with member emails readable, and every person who left has no Slack account or a deactivated one, or is not due yet, with at least one person judged.",
        fails_when: "A person who left still has an active Slack account after their end date plus the grace days.",
        insufficient_when: "The member listing or admin.users.list could not be read to its last page or was refused, users:read.email was not granted or member emails could not be read, Slack listed no active member, no HR connector has recorded a roster, or the latest roster was not read in full. Also when a person who left has no work email recorded, or has an active Slack account after their end date while Leaver grace days is not set, their end date is not recorded, or their account is reached by more than one person on the roster, or their work email by more than one Slack account.",
        ..RuleVersion::BASE
    }],
};

/// The days after a person's end date that the Slack account of someone who left may still be
/// active. The research states no value for this exact parameter, so it has no default.
pub const LEAVER_GRACE_DAYS: Parameter = shared::grace_days_parameter(
    "The whole days after a person's end date that the Slack account of someone who left may still be active. 0 means the day after the end date.",
);

/// The settings of the Slack leaver test.
pub const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: LEAVERS_DEACTIVATED.id,
    parameters: &[LEAVER_GRACE_DAYS],
};

/// The leaver rule version whose records replay judges again with their recorded grace days.
pub const LEAVERS_JUDGE: Judge = Judge {
    rule_id: LEAVERS_DEACTIVATED.id,
    rule_version: LEAVERS_DEACTIVATED.version,
    judge: judge_leavers,
};

type Standing = shared::Standing<()>;

/// One human Slack account merged from `users.list` and, on Enterprise, `admin.users.list`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SlackAccount<'a> {
    user_id: &'a str,
    display_name: &'a str,
    email: Option<String>,
    deleted: bool,
    is_active: Option<bool>,
    deactivated_ts: Option<i64>,
    from_admin_only: bool,
}

impl SlackAccount<'_> {
    fn deactivated(&self) -> bool {
        match self.is_active {
            Some(active) => !active,
            None => self.deleted,
        }
    }

    fn status_text(&self) -> &'static str {
        match self.is_active {
            Some(true) => "is_active: true",
            Some(false) => "is_active: false",
            None if self.deleted => "deleted: true",
            None => "deleted: false",
        }
    }
}

impl shared::Account for SlackAccount<'_> {
    type Inactive = ();

    fn id(&self) -> &str {
        self.user_id
    }

    fn emails(&self) -> impl Iterator<Item = &str> {
        self.email.as_deref().into_iter()
    }

    fn inactive(&self) -> Option<()> {
        self.deactivated().then_some(())
    }
}

fn judge_leavers(judged: &Judged<'_>) -> Option<Outcome> {
    shared::judge_leavers(judged, LEAVERS_PARAMETERS.parameters)
}

fn deactivated_at(timestamp: Option<i64>) -> String {
    let Some(ts) = timestamp.filter(|&value| value > 0) else {
        return String::new();
    };
    match DateTime::from_timestamp(ts, 0) {
        Some(at) => format!(
            ", deactivated_ts {ts} ({})",
            at.format("%-d %b %Y, %H:%M UTC")
        ),
        None => format!(", deactivated_ts {ts}"),
    }
}

fn observation(
    reading: &Reading<'_>,
    key: String,
    label: &str,
    detail: String,
    source: String,
) -> Observation {
    Observation {
        key,
        label: label.to_owned(),
        detail,
        source,
        observed_at: reading.finished_at,
    }
}

fn leaver_fact(
    reading: &Reading<'_>,
    source: &str,
    grace: Option<u32>,
    today: NaiveDate,
    leaver: &shared::EvaluatedLeaver<'_, '_, SlackAccount<'_>, ()>,
) -> Observation {
    let person = leaver.person;
    let name = person.work_email.as_deref().unwrap_or("no work email");
    let left = person.end_date.map_or_else(
        || "with no end date recorded".to_owned(),
        |end| format!("on {}", shared::day(end)),
    );
    let account = match leaver.account {
        Some(account) if !account.display_name.trim().is_empty() => format!(
            "Their Slack account ({}, {})",
            account.display_name, account.user_id
        ),
        Some(account) => format!("Their Slack account ({})", account.user_id),
        None => "Their Slack account".to_owned(),
    };
    let status = leaver
        .account
        .map_or("deleted: false", SlackAccount::status_text);
    let (label, detail) = match leaver.standing {
        Standing::ActiveAfterGrace => (
            "Account still active",
            format!(
                "{name} left {left}. {account} ({status}) is still active {} days after the end date, past the {} grace days.",
                person.end_date.map_or(0, |end| (today - end).num_days()),
                grace.unwrap_or_default(),
            ),
        ),
        Standing::NoAccount => (
            "No account",
            format!("{name} left {left}. No Slack account has this email."),
        ),
        Standing::Inactive(()) => {
            let when = deactivated_at(leaver.account.and_then(|found| found.deactivated_ts));
            (
                "Account deactivated",
                format!("{name} left {left}. {account} is deactivated ({status}{when})."),
            )
        }
        Standing::NotDue => (
            "Not due yet",
            format!(
                "{name} left {left}. {account} ({status}) is still active; the end date plus the grace days has not passed."
            ),
        ),
        Standing::GraceNotSet => (
            "Undecided",
            format!(
                "{name} left {left}. {account} ({status}) is still active, and the leaver grace days are not set."
            ),
        ),
        Standing::NoEndDate => (
            "Undecided",
            format!(
                "{name} is recorded as having left {left}. {account} ({status}) is still active."
            ),
        ),
        Standing::NoWorkEmail => (
            "Undecided",
            format!(
                "A person recorded as having left {left} has no work email in {source}, so no Slack account can be matched to them."
            ),
        ),
        Standing::Ambiguous => (
            "Undecided",
            format!(
                "{name} left {left}. More than one Slack account has this email, or more than one person on the roster reaches the account, so no account can be matched to them alone."
            ),
        ),
    };
    let provenance = match leaver.account {
        Some(account) if account.from_admin_only => format!(
            "{source} person {}; {ADMIN_SOURCE}, user {}",
            person.id, account.user_id
        ),
        Some(account) if account.is_active.is_some() => format!(
            "{source} person {}; {SOURCE} and {ADMIN_SOURCE}, user {}",
            person.id, account.user_id
        ),
        Some(account) => format!(
            "{source} person {}; {SOURCE}, user {}",
            person.id, account.user_id
        ),
        None => format!("{source} person {}", person.id),
    };
    observation(
        reading,
        shared::leaver_key(leaver.standing.order(), &person.id),
        label,
        detail,
        provenance,
    )
}

/// A result that judged nobody: insufficient evidence with `coverage`, the gap that says why and,
/// when an HR connector recorded one, the roster it would have been judged against.
fn not_judged(
    reading: &Reading<'_>,
    coverage: Coverage,
    gap: Observation,
    roster: Option<&Recorded>,
    settings: &Settings,
    description: String,
) -> CheckResult {
    let mut facts: Vec<Observation> = reading.plan_observation().into_iter().collect();
    facts.push(gap);
    facts.extend(roster.map(|recorded| shared::roster_fact(recorded, reading.finished_at)));
    CheckResult::new(
        reading.collection(LEAVERS_DEACTIVATED, coverage),
        Outcome::InsufficientEvidence,
        facts,
        description,
    )
    .with_judged(serde_json::to_value(shared::LeaverInputs::default()).unwrap_or_default())
    .with_settings(settings.clone())
}

/// Merges human Slack accounts from `users.list` and, on Enterprise, `admin.users.list` (active
/// and `is_active=false`), deduplicated by Slack user ID so a user seen across pages never counts
/// as two accounts. User IDs excluded as non-person by `users.list` (or either admin listing) are
/// never re-inserted from another listing that omits those flags.
fn merge_accounts<'a>(reading: &Reading<'a>) -> Vec<SlackAccount<'a>> {
    let mut non_person_ids: BTreeSet<&'a str> = BTreeSet::new();
    for member in &reading.listing.members {
        if !member.person() {
            non_person_ids.insert(member.id.as_str());
        }
    }
    for listing in [reading.deactivated_admin, reading.admin]
        .into_iter()
        .flatten()
    {
        for user in &listing.users {
            if !user.person() {
                non_person_ids.insert(user.id.as_str());
            }
        }
    }

    let mut admin_by_id: BTreeMap<&'a str, (&'a AdminUser, Option<bool>)> = BTreeMap::new();
    if let Some(admin) = reading.deactivated_admin {
        for user in &admin.users {
            if !non_person_ids.contains(user.id.as_str()) {
                admin_by_id.insert(user.id.as_str(), (user, user.is_active.or(Some(false))));
            }
        }
    }
    if let Some(admin) = reading.admin {
        for user in &admin.users {
            if !non_person_ids.contains(user.id.as_str()) {
                admin_by_id.insert(user.id.as_str(), (user, user.is_active.or(Some(true))));
            }
        }
    }
    let mut accounts: BTreeMap<&'a str, SlackAccount<'a>> = BTreeMap::new();
    for member in &reading.listing.members {
        if non_person_ids.contains(member.id.as_str()) {
            continue;
        }
        let admin = admin_by_id.get(member.id.as_str()).copied();
        let email = member
            .email()
            .or_else(|| admin.and_then(|(user, _)| user.email()))
            .map(shared::normalize_email);
        accounts.insert(
            member.id.as_str(),
            SlackAccount {
                user_id: member.id.as_str(),
                display_name: member.display_name(),
                email,
                deleted: member.deleted,
                is_active: admin.and_then(|(_, is_active)| is_active),
                deactivated_ts: admin
                    .and_then(|(user, _)| user.deactivated_ts)
                    .filter(|&ts| ts > 0),
                from_admin_only: false,
            },
        );
    }
    for (&id, &(admin, is_active)) in &admin_by_id {
        accounts.entry(id).or_insert_with(|| SlackAccount {
            user_id: id,
            display_name: admin.email().unwrap_or(id),
            email: admin.email().map(shared::normalize_email),
            deleted: is_active == Some(false),
            is_active,
            deactivated_ts: admin.deactivated_ts.filter(|&ts| ts > 0),
            from_admin_only: true,
        });
    }
    accounts.into_values().collect()
}

/// Builds the `evidence-gap-admin` detail naming every failing Enterprise `admin.users.list`
/// listing, its error, and the remediation for each error class without hiding permission or plan
/// failures behind transient errors.
fn admin_error_detail(errors: &[(&str, SlackError)]) -> String {
    let summary = match errors {
        [(name, error)] => format!("Slack {name} could not be read in full ({error})."),
        [(first_name, first_error), (second_name, second_error)] if first_error == second_error => {
            format!(
                "Slack {first_name} and {second_name} could not be read in full ({first_error})."
            )
        }
        _ => {
            let parts: Vec<String> = errors
                .iter()
                .map(|(name, error)| format!("{name} could not be read in full ({error})"))
                .collect();
            format!("Slack {}.", parts.join("; "))
        }
    };
    let has_permission = errors
        .iter()
        .any(|(_, error)| matches!(error, SlackError::MissingScope | SlackError::Authentication));
    let has_plan = errors
        .iter()
        .any(|(_, error)| matches!(error, SlackError::Plan));
    let has_transient = errors.iter().any(|(_, error)| {
        !matches!(
            error,
            SlackError::MissingScope | SlackError::Authentication | SlackError::Plan
        )
    });
    let mut sentences = vec![summary];
    if has_permission {
        sentences.push(format!(
            "Reconnect through the Enterprise organization install with {ADMIN_USERS_READ} using an Org Owner or Org Admin token and run the check again."
        ));
    }
    if has_plan {
        sentences.push(
            "Reading Enterprise user state requires a Slack Enterprise plan with Admin API access enabled."
                .to_owned(),
        );
    }
    if has_transient && !has_permission {
        sentences.push("Run the check again once Slack answers.".to_owned());
    }
    sentences.join(" ")
}

/// The Slack leaver rule over one reading and the latest roster an HR connector recorded for the
/// workspace, judged on the day the run finished with `settings`, which the result records with
/// what it judged. Each person who left is one observation, failures first. When the export of
/// every person would not fit, the most that fit are listed and one more observation counts the
/// rest; the summary counts every person.
pub(super) fn leavers_result<'a>(
    reading: &Reading<'_>,
    workspace: &str,
    roster: impl Into<crate::hr_roster::LatestRef<'a>>,
    settings: &Settings,
) -> CheckResult {
    let roster = roster.into();
    let single_roster = roster.single();
    let team_name = reading.team_name;
    let not_judged_description = format!(
        "The Slack accounts of the people who left could not be judged in Slack {team_name}."
    );
    if let Some(error) = reading.listing.error {
        let detail = match error {
            SlackError::MissingScope => format!(
                "Slack refused users.list ({error}). Grant {USERS_READ} and {USERS_READ_EMAIL} on the Slack app, reconnect Slack and run the check again."
            ),
            SlackError::Authentication => format!(
                "Slack refused the connector's token ({error}). Reconnect Slack with a workspace owner's or admin's token and run the check again."
            ),
            SlackError::NoActiveMembers => format!(
                "Slack {team_name} listed no active member, so no person who left can be matched to a Slack account. Check the Slack connection and run the check again."
            ),
            _ => format!(
                "The Slack member list could not be read in full ({error}), so no person who left is judged."
            ),
        };
        return not_judged(
            reading,
            reading.coverage(),
            observation(
                reading,
                "evidence-gap".to_owned(),
                "Evidence gap",
                detail,
                SOURCE.to_owned(),
            ),
            single_roster,
            settings,
            not_judged_description,
        );
    }
    let accounts = merge_accounts(reading);
    if accounts.is_empty() {
        return not_judged(
            reading,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            observation(
                reading,
                "evidence-gap-directory".to_owned(),
                "Evidence gap",
                format!(
                    "Slack {team_name} returned no human accounts, so no person who left can be matched to a Slack account."
                ),
                SOURCE.to_owned(),
            ),
            single_roster,
            settings,
            not_judged_description,
        );
    }
    let missing_email_scope = !reading.granted_scopes.is_empty()
        && !reading
            .granted_scopes
            .iter()
            .any(|scope| scope == USERS_READ_EMAIL);
    let any_email = accounts.iter().any(|account| account.email.is_some());
    if missing_email_scope || !any_email {
        let detail = if missing_email_scope {
            format!(
                "The Slack token does not hold {USERS_READ_EMAIL}, so member email addresses cannot be read to match people who left. Add {USERS_READ_EMAIL} to the Slack app, reconnect Slack and run the check again."
            )
        } else {
            format!(
                "Slack returned no member email addresses from users.list; reading emails requires the {USERS_READ_EMAIL} user scope. Add {USERS_READ_EMAIL} to the Slack app, reconnect Slack and run the check again."
            )
        };
        return not_judged(
            reading,
            Coverage::interrupted(false, CoverageReason::MissingPermission),
            observation(
                reading,
                "evidence-gap-email-scope".to_owned(),
                "Evidence gap",
                detail,
                SOURCE.to_owned(),
            ),
            single_roster,
            settings,
            format!(
                "The Slack accounts of the people who left could not be judged in Slack {team_name}: {USERS_READ_EMAIL} is required to match members by email."
            ),
        );
    }
    let Some(recorded) = single_roster.filter(|recorded| recorded.roster.complete) else {
        let description = match roster {
            crate::hr_roster::LatestRef::Multiple(providers) => format!(
                "The Slack accounts of the people who left could not be judged in Slack {team_name}: {}",
                crate::hr_roster::multiple_sources_detail(providers)
            ),
            _ => format!(
                "The Slack accounts of the people who left could not be judged in Slack {team_name}: no people roster was read in full."
            ),
        };
        return not_judged(
            reading,
            Coverage::interrupted(false, shared::missing_roster_reason(roster)),
            shared::missing_roster_gap(roster, reading.finished_at),
            single_roster,
            settings,
            description,
        );
    };
    let source = recorded.source_label();
    let grace = shared::grace_days(settings);
    let today = reading.finished_at.date_naive();
    let evaluation = shared::evaluate_with_conflicts(
        &accounts,
        &recorded.roster.people,
        &recorded.roster.conflicts,
        grace,
        today,
    );
    let count = |standing: Standing| evaluation.count(|found| found == standing);
    let total = evaluation.leavers.len();
    let undecided = evaluation.count(Standing::undecided);
    let conflicts = recorded.roster.conflicts.len();
    let judged = evaluation.count(Standing::passes) + count(Standing::ActiveAfterGrace);
    let waiting = count(Standing::GraceNotSet);
    let active_without_email = accounts
        .iter()
        .filter(|account| !account.deactivated() && account.email.is_none())
        .count();

    let mut coverage = Coverage::complete();
    if waiting > 0 {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    let admin_errors: Vec<(&str, SlackError)> = [
        ("admin.users.list", reading.admin),
        (
            "admin.users.list (is_active=false)",
            reading.deactivated_admin,
        ),
    ]
    .into_iter()
    .filter_map(|(name, listing)| listing.and_then(|listing| listing.error.map(|e| (name, e))))
    .collect();
    for (_, error) in &admin_errors {
        // `users.list` already succeeded and yielded human accounts (checked above), so a failing
        // Enterprise `admin.users.list` listing records partial coverage, never unknown.
        coverage = coverage.and(true, reason(*error));
    }
    if active_without_email > 0 {
        coverage = coverage.and(true, CoverageReason::MissingPermission);
    }
    let outcome = if evaluation.outcome != Outcome::Failed && conflicts > 0 {
        Outcome::InsufficientEvidence
    } else {
        evaluation.outcome
    };

    let summary_detail = if conflicts == 0 {
        format!(
            "{judged} of {total} people who left were judged. No account: {}. Deactivated account: {}. Account still active after the grace days: {}. Not due yet: {}. Undecided: {undecided}.",
            count(Standing::NoAccount),
            count(Standing::Inactive(())),
            count(Standing::ActiveAfterGrace),
            count(Standing::NotDue),
        )
    } else {
        format!(
            "{judged} of {total} people who left were judged. No account: {}. Deactivated account: {}. Account still active after the grace days: {}. Not due yet: {}. Undecided: {undecided}. Conflicting HR records: {conflicts}.",
            count(Standing::NoAccount),
            count(Standing::Inactive(())),
            count(Standing::ActiveAfterGrace),
            count(Standing::NotDue),
        )
    };
    let mut facts: Vec<Observation> = reading.plan_observation().into_iter().collect();
    facts.push(shared::roster_fact(recorded, reading.finished_at));
    facts.push(observation(
        reading,
        "summary".to_owned(),
        "People who left",
        summary_detail,
        format!("{SOURCE} and the {source} people roster"),
    ));
    if waiting > 0 {
        facts.push(observation(
            reading,
            "evidence-gap-grace-days".to_owned(),
            "Evidence gap",
            format!(
                "{} is not set, so {waiting} {} who left and whose Slack account is still active after the end date {} not judged. Set it on this test's page and run the check again.",
                LEAVER_GRACE_DAYS.label,
                if waiting == 1 { "person" } else { "people" },
                if waiting == 1 { "is" } else { "are" },
            ),
            "Open Compliance test settings".to_owned(),
        ));
    }
    if !admin_errors.is_empty() {
        facts.push(observation(
            reading,
            "evidence-gap-admin".to_owned(),
            "Evidence gap",
            admin_error_detail(&admin_errors),
            ADMIN_SOURCE.to_owned(),
        ));
    }
    if active_without_email > 0 {
        facts.push(observation(
            reading,
            "evidence-gap-member-emails".to_owned(),
            "Evidence gap",
            format!(
                "{active_without_email} active Slack {} returned no email address; matching requires {USERS_READ_EMAIL}.",
                if active_without_email == 1 {
                    "account"
                } else {
                    "accounts"
                },
            ),
            SOURCE.to_owned(),
        ));
    }
    if total == 0 && conflicts == 0 {
        facts.push(shared::nobody_left_fact(&source, reading.finished_at));
    }
    let conflict_facts =
        crate::hr_roster::conflict_observations(&recorded.roster.conflicts, reading.finished_at);
    let description = format!(
        "Slack accounts of the {total} people who left, from the {source} roster, in Slack {team_name}."
    );
    let inputs = serde_json::to_value(shared::LeaverInputs::of_with_conflicts(
        &evaluation,
        conflicts,
    ))
    .unwrap_or_default();
    let failing_count = evaluation
        .leavers
        .iter()
        .take_while(|leaver| leaver.standing.order() == 0)
        .count();
    let listable_total = total + conflict_facts.len();
    let resources =
        if coverage.state() == CoverageState::Complete && undecided == 0 && conflicts == 0 {
            evaluation.leavers[..failing_count]
                .iter()
                .map(|leaver| {
                    let account = leaver.account?;
                    failing_member(account.user_id, account.display_name)
                })
                .collect()
        } else {
            None
        };
    let result = shared::fit_within_export(workspace, listable_total, |kept| {
        let kept_failing = kept.min(failing_count);
        let kept_conflicts = (kept - kept_failing).min(conflict_facts.len());
        let kept_rest = kept - kept_failing - kept_conflicts;
        let kept_leavers = kept_failing + kept_rest;

        let mut observations = facts.clone();
        observations.extend(conflict_facts[..kept_conflicts].iter().cloned());
        if kept_conflicts < conflict_facts.len() {
            observations.push(shared::unlisted_conflicts_fact(
                conflict_facts.len() - kept_conflicts,
                reading.finished_at,
            ));
        }
        observations.extend(evaluation.leavers[..kept_leavers].iter().map(|leaver| {
            let person_source = leaver.person.source_label(recorded.provider);
            leaver_fact(reading, &person_source, grace, today, leaver)
        }));
        if kept_leavers < total {
            observations.push(shared::unlisted_leavers_fact(
                total - kept_leavers,
                &source,
                reading.finished_at,
            ));
        }
        CheckResult::new(
            reading.collection(LEAVERS_DEACTIVATED, coverage.clone()),
            outcome,
            observations,
            description.clone(),
        )
        .with_blocking_settings((waiting > 0).then_some(LEAVER_GRACE_DAYS.key))
        .with_judged(inputs.clone())
        .with_settings(settings.clone())
    });
    portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
}

#[cfg(test)]
mod tests;
