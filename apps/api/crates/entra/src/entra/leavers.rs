//! Accounts of people who left. The connector gives its accounts to the leaver test every
//! workforce directory shares ([`directory`]), which matches them with the workspace's people.
//! Not part of the tenant snapshot: a gap here leaves the other checks and the connection health as
//! they are.

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::{
    Config, EXTERNAL_USER_MARK, PEOPLE_PAGE_SIZE,
    collect::{PopulateStop, renew_m365_lease},
    rules::{COLLECTOR_VERSION, USERS},
    run::Lease,
    source::{Fetch, GRAPH, Listing, SourceError, list_all_with_lease},
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        leavers::{
            self as shared,
            directory::{Directory, DirectoryAccount, Unread},
        },
        portable::{Judge, Judged},
    },
    hr_roster::Latest,
    test_settings::{RuleParameters, Settings},
};

const NAME: &str = "Microsoft Entra ID";
/// How `proxyAddresses` marks an email address.
const EMAIL_PREFIX: &str = "smtp:";

pub const LEAVERS_DISABLED: RuleIdentity = RuleIdentity {
    id: "microsoft-entra-id-leavers-disabled",
    version: "microsoft-entra-id-leavers-disabled@1",
    provider: Provider::Entra,
    permissions: &[USERS],
    check_prefix: "microsoft-entra-id-leavers-disabled",
    record_addressed: true,
    title: "Entra ID accounts of people who left are closed",
    statement: "Every person the people list records as having left has no Microsoft Entra ID account, or a disabled one, once the grace days after their end date have passed.",
};

pub const CATALOG_LEAVERS_DISABLED: CatalogRule = CatalogRule {
    rule: LEAVERS_DISABLED,
    resource_scope: "Every person the workspace's people list records as having left, and the account of the connected tenant whose email, other email, email alias or user principal name is their work email.",
    how_to_fix: "In the Microsoft Entra admin center open Users, find each account named here and disable or delete it. When evidence is insufficient, grant User.Read.All, choose a source of people (People, Source) and wait until it is read in full, record a work email and an end date for every person who left, set Leaver grace days in this test's Settings and run the check again.",
    versions: &[RuleVersion {
        version: LEAVERS_DISABLED.version,
        why_it_matters: Some(
            "One Entra ID account opens Microsoft 365 and every app behind it, so an account that outlives the job keeps all of them open.",
        ),
        checks: "Lists every user of the tenant, guests included, and matches each person who left by work email with an account's email, other emails, email aliases or user principal name, without regard to case. An enabled account counts against the person once their end date plus the grace days is before the day of the run. When nobody who left is due yet, the result is not applicable.",
        passes_when: "The users and the people list were read in full, and every person who left has no account or a disabled one, or is not due yet, with at least one person judged.",
        fails_when: "A person who left still has an enabled account after their end date plus the grace days. The record names each one.",
        insufficient_when: "The users or the people list could not be read in full or are missing, or Microsoft did not state whether an account is enabled or gave an enabled account no address or left one of its address fields out. Also when a person who left has no work email, has conflicting records, or has an enabled account and no end date, or one that is not theirs alone, or when Leaver grace days is not set and an account is still enabled after the end date.",
    }],
};

pub const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: LEAVERS_DISABLED.id,
    parameters: &[shared::grace_days_parameter(
        "The whole days after a person's end date that their Entra ID account may still be enabled. 0 means the day after the end date.",
    )],
};

pub const LEAVERS_JUDGE: Judge = Judge {
    rule_id: LEAVERS_DISABLED.id,
    rule_version: LEAVERS_DISABLED.version,
    judge,
};

fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    shared::judge_leavers(judged, LEAVERS_PARAMETERS.parameters)
}

pub fn users_url() -> String {
    format!(
        "{GRAPH}/users?$select=id,mail,userPrincipalName,proxyAddresses,otherMails,accountEnabled,userType&$top={PEOPLE_PAGE_SIZE}"
    )
}

/// Every user of the tenant, for this check and the one on MFA, renewing the run's lease between pages.
pub(super) async fn read(
    fetch: &impl Fetch,
    lease: Option<(&str, Lease<'_>)>,
) -> Result<Listing, PopulateStop> {
    list_all_with_lease(fetch, users_url(), || renew_m365_lease(fetch, lease)).await
}

/// `None` when Microsoft Graph left out the ID.
fn account(user: &Value) -> Option<DirectoryAccount> {
    let id = user["id"].as_str()?.to_owned();
    let principal = user["userPrincipalName"].as_str();
    let aliases = user["proxyAddresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|address| {
            let address = address.as_str()?;
            let (kind, email) = address.split_at_checked(EMAIL_PREFIX.len())?;
            kind.eq_ignore_ascii_case(EMAIL_PREFIX).then_some(email)
        });
    let others = user["otherMails"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    let enabled = user["accountEnabled"].as_bool();
    // Microsoft Graph writes a selected field that is empty as null or an empty list.
    let stated = |field: &str, valid: fn(&Value) -> bool| {
        user.get(field)
            .is_some_and(|value| value.is_null() || valid(value))
    };
    let list = |value: &Value| {
        value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string))
    };
    Some(DirectoryAccount {
        name: principal.unwrap_or(&id).to_owned(),
        emails: user["mail"]
            .as_str()
            .into_iter()
            // A guest's principal name only looks like an address.
            .chain(principal.filter(|name| !name.contains(EXTERNAL_USER_MARK)))
            .chain(aliases)
            .chain(others)
            .filter(|address| address.contains('@'))
            .map(str::to_owned)
            .collect(),
        address_unstated: principal.is_none()
            || !(stated("mail", Value::is_string)
                && stated("proxyAddresses", list)
                && stated("otherMails", list)),
        closed: enabled.map(|enabled| !enabled),
        state: match enabled {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "not stated",
        }
        .to_owned(),
        id,
    })
}

fn unread(error: SourceError) -> Unread {
    let why = match error {
        SourceError::Refused | SourceError::NoPrivilegedIdentityManagement => {
            return Unread {
                reason: error.reason(),
                detail: format!(
                    "Microsoft Graph did not allow the user list to be read. This check needs {USERS} with admin consent."
                ),
            };
        }
        SourceError::NoToken | SourceError::Unauthorized => {
            "Microsoft Entra ID refused the app registration's credential"
        }
        SourceError::RateLimited => "Microsoft Graph limited the requests of this run",
        SourceError::PaginationGap => "the list stopped before its last page",
        SourceError::ResponseTooLarge => "an answer was larger than this server accepts",
        SourceError::NotFound | SourceError::Unavailable => "Microsoft Graph did not answer",
    };
    Unread {
        reason: error.reason(),
        detail: format!("The user list could not be read in full: {why}."),
    }
}

/// The check over one read of the tenant's users and the workspace's people list.
pub fn result(
    config: &Config,
    users: &Listing,
    people: &Latest,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let accounts = match users.gap {
        Some(error) => Err(unread(error)),
        None => users
            .items
            .iter()
            .map(|user| {
                account(user).ok_or_else(|| Unread {
                    reason: SourceError::Unavailable.reason(),
                    detail: "Microsoft Graph listed a user without an ID, so no person who left is judged."
                        .to_owned(),
                })
            })
            .collect(),
    };
    Directory {
        workspace: &config.workspace,
        name: NAME,
        source: "Microsoft Graph users",
        closed: "disabled",
        not_listed: " Deleted accounts are not in this list.",
        resource: "user",
        collection: &|coverage| Collection {
            rule: LEAVERS_DISABLED,
            target: Target {
                id: config.tenant_id.clone(),
                name: config.tenant_id.clone(),
            },
            run: CollectionRun {
                requested_scope: vec![config.tenant_id.clone()],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
    }
    .result(accounts, people, settings)
}
