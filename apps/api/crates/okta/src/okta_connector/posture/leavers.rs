//! Accounts of people who left. The connector gives its accounts to the leaver test every
//! workforce directory shares ([`directory`]), which matches them with the workspace's people.

use super::{
    super::rules::USERS_SCOPE,
    PROVIDER, Readings, Run, SOURCE,
    accounts::{self, User},
    error_detail,
};
use crate::{
    connector_contract::{
        CheckResult, Outcome, RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        leavers::{
            self as shared,
            directory::{Directory, DirectoryAccount, Unread},
        },
        portable::Judged,
    },
    hr_roster::Latest,
    test_settings::{RuleParameters, Settings},
};

pub const LEAVERS: RuleIdentity = RuleIdentity {
    id: "okta.leavers-deactivated",
    version: "okta.leavers-deactivated@1",
    provider: PROVIDER,
    permissions: &[USERS_SCOPE],
    check_prefix: "okta-leavers-deactivated",
    record_addressed: true,
    title: "Okta accounts of people who left are closed",
    statement: "Every person the people list records as having left has no Okta account, or a deactivated or suspended one, once the grace days after their end date have passed.",
};

pub const LEAVERS_CATALOG: CatalogRule = CatalogRule {
    rule: LEAVERS,
    resource_scope: "Every person the workspace's people list records as having left, and the Okta account whose email or username is their work email.",
    how_to_fix: "In the Okta Admin Console open Directory > People, find each account named here and deactivate it. When evidence is insufficient, grant the service app okta.users.read, choose a source of people (People, Source) and wait until it is read in full, record a work email and an end date for every person who left, set Leaver grace days in this test's Settings and run the check again.",
    versions: &[RuleVersion {
        version: LEAVERS.version,
        why_it_matters: Some(
            "One Okta account opens every app behind it, so an account that outlives the job keeps all of them open.",
        ),
        checks: "Lists every account of the org that is not deactivated and matches each person who left by work email with an account's email or username, without regard to case. An account that is not suspended counts against the person once their end date plus the grace days is before the day of the run. An account that is locked, waits for a password or was never activated is still open, because it can be used again. When nobody who left is due yet, the result is not applicable.",
        passes_when: "The accounts and the people list were read in full, and every person who left has no account or a suspended one, or is not due yet, with at least one person judged.",
        fails_when: "A person who left still has an open account after their end date plus the grace days. The record names each one.",
        insufficient_when: "The accounts or the people list could not be read in full or are missing, or an account has a status this check does not know, no address or no email. Also when a person who left has no work email, has conflicting records, or has an open account and no end date, or one that is not theirs alone, or when Leaver grace days is not set and an account is still open after the end date.",
    }],
};

pub const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: LEAVERS.id,
    parameters: &[shared::grace_days_parameter(
        "The whole days after a person's end date that their Okta account may still be open. 0 means the day after the end date.",
    )],
};

pub(super) fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    shared::judge_leavers(judged, LEAVERS_PARAMETERS.parameters)
}

fn account(user: &User) -> DirectoryAccount {
    DirectoryAccount {
        id: user.id.clone(),
        name: accounts::shown_login(user.login(), &user.id),
        emails: [user.email(), user.login()]
            .into_iter()
            .flatten()
            .filter(|address| address.contains('@'))
            .map(str::to_owned)
            .collect(),
        address_unstated: user.email().is_none() || user.login().is_none(),
        closed: accounts::can_sign_in(&user.status)
            .map(|_| matches!(user.status.as_str(), "SUSPENDED" | "DEPROVISIONED")),
        state: user.status.clone(),
    }
}

pub(super) fn result(
    run: &Run<'_>,
    readings: &Readings,
    roster: &Latest,
    settings: &Settings,
) -> CheckResult {
    Directory {
        workspace: run.workspace,
        name: "Okta",
        source: SOURCE,
        closed: "suspended",
        not_listed: " Okta leaves deactivated accounts out of this list.",
        resource: "okta-user",
        collection: &|coverage| run.collection(LEAVERS, coverage),
    }
    .result(
        readings
            .users
            .as_ref()
            .map(|users| users.iter().map(account).collect())
            .map_err(|error| Unread {
                reason: super::coverage_reason(*error),
                detail: error_detail(*error, LEAVERS, "Okta accounts"),
            }),
        roster,
        settings,
    )
}
