//! Whether every member account of the tenant has multi-factor authentication set up, from the
//! registration report. The administrator check reads who holds a role and whether MFA is
//! enforced; this one reads everyone and says nothing about enforcement. Not part of the tenant
//! snapshot: a gap here leaves the other checks and the connection health as they are.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    Config, EXTERNAL_USER_MARK,
    collect::{PopulateStop, renew_m365_lease},
    rules::{AUDIT_LOG, COLLECTOR_VERSION, REGISTRATION_LAG_HOURS, REGISTRATION_LICENCE, USERS},
    run::Lease,
    source::{Fetch, GRAPH, Listing, SourceError, list_all_with_lease},
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        settle,
    },
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

const USERS_SOURCE: &str = "Microsoft Graph users";
const REGISTRATION_SOURCE: &str = "Microsoft Graph user registration details";

pub const USERS_MFA: RuleIdentity = RuleIdentity {
    id: "microsoft-entra-id-users-mfa",
    version: "microsoft-entra-id-users-mfa@1",
    provider: Provider::Entra,
    permissions: &[USERS, AUDIT_LOG],
    check_prefix: "microsoft-entra-id-users-mfa",
    record_addressed: true,
    title: "Every Entra ID user has MFA set up",
    statement: "Every enabled member account of the tenant, except guests and the accounts this workspace excludes, is MFA capable: it registered a strong method that the tenant's policy allows. Whether sign-in asks for it is not part of this check.",
};

pub const CATALOG_USERS_MFA: CatalogRule = CatalogRule {
    rule: USERS_MFA,
    resource_scope: "Every enabled member account of the connected tenant. Disabled accounts, guests and other external accounts, and the accounts excluded in this test's settings are left out and counted apart.",
    how_to_fix: "Ask each person named here to register a method at https://aka.ms/mfasetup, and require registration with a Conditional Access policy or security defaults. Block sign-in for shared mailboxes and unused accounts. Put emergency and service accounts that cannot register under Excluded accounts in this test's Settings. When evidence is insufficient, grant User.Read.All and AuditLog.Read.All with admin consent and make sure the tenant has Microsoft Entra ID P1 or P2.",
    versions: &[RuleVersion {
        version: USERS_MFA.version,
        why_it_matters: Some(
            "A stolen password is enough to enter any account without a second factor, and one ordinary account is often the way to the rest.",
        ),
        checks: "Lists every user of the tenant and Microsoft's registration report, and reads for each enabled member account whether it is MFA capable. The report can be up to 36 hours behind and leaves out MFA at another identity provider.",
        passes_when: "Both lists were read in full, and every enabled member account that is not excluded is MFA capable, with at least one judged.",
        fails_when: "An enabled member account that is not excluded is not MFA capable, also when it registered a method the tenant's policy does not allow. The record names each one.",
        insufficient_when: "Either list could not be read in full, for example without the permission or the licence it needs; Microsoft did not state whether an account is enabled, whether it is a guest or whether it is MFA capable, or the report does not list the account yet; or no account is left to judge.",
    }],
};

/// Accounts the workspace leaves out, such as emergency accounts. They are named in every result.
const EXCLUDED_ACCOUNTS: Parameter = Parameter {
    key: "excluded_accounts",
    label: "Excluded accounts",
    description: "Object IDs of emergency and service accounts this check leaves out. Each result names them.",
    kind: Kind::Names,
    default: None,
    valid_name: super::valid_guid,
    name_hint: "Microsoft Entra object ID",
    ignore_case: true,
};

pub const USERS_MFA_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: USERS_MFA.id,
    parameters: &[EXCLUDED_ACCOUNTS],
};

pub const USERS_MFA_JUDGE: Judge = Judge {
    rule_id: USERS_MFA.id,
    rule_version: USERS_MFA.version,
    judge,
};

fn excluded_ids(settings: &Settings) -> BTreeSet<String> {
    settings
        .names(EXCLUDED_ACCOUNTS.key)
        .unwrap_or_default()
        .into_iter()
        .map(|id| id.to_ascii_lowercase())
        .collect()
}

/// How many accounts stand where, which is all the outcome rests on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Counts {
    capable: usize,
    not_capable: usize,
    undecided: usize,
    disabled: usize,
    guests: usize,
    excluded: usize,
}

impl Counts {
    fn judged(&self) -> usize {
        self.capable + self.not_capable
    }

    fn outcome(&self) -> Outcome {
        if self.not_capable > 0 {
            Outcome::Failed
        } else if self.undecided > 0 || self.capable == 0 {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        }
    }
}

fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(USERS_MFA_PARAMETERS.parameters) {
        return None;
    }
    let counts: Counts = serde_json::from_value(judged.judged.clone()).ok()?;
    (counts.excluded <= excluded_ids(&judged.settings).len()).then(|| counts.outcome())
}

fn registrations_url() -> String {
    format!("{GRAPH}/reports/authenticationMethods/userRegistrationDetails")
}

/// The registration report of every user, renewing the run's lease between pages.
pub(super) async fn read(
    fetch: &impl Fetch,
    lease: Option<(&str, Lease<'_>)>,
) -> Result<Listing, PopulateStop> {
    list_all_with_lease(fetch, registrations_url(), || {
        renew_m365_lease(fetch, lease)
    })
    .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Standing {
    NotCapable { registered: Option<bool> },
    Undecided(&'static str),
    NotInReport,
    Excluded,
    Capable,
    Disabled,
    Guest,
}

/// What Microsoft's report says of one account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Registration {
    capable: Option<bool>,
    registered: Option<bool>,
}

/// The report by account. Rows without an ID are counted by the caller, and an account listed
/// twice with different facts has none.
fn registrations(report: &Listing) -> BTreeMap<String, Registration> {
    let mut found = BTreeMap::new();
    for row in &report.items {
        let Some(id) = row["id"].as_str() else {
            continue;
        };
        let stated = Registration {
            capable: row["isMfaCapable"].as_bool(),
            registered: row["isMfaRegistered"].as_bool(),
        };
        found
            .entry(id.to_ascii_lowercase())
            .and_modify(|earlier: &mut Registration| {
                if *earlier != stated {
                    *earlier = Registration {
                        capable: None,
                        registered: None,
                    };
                }
            })
            .or_insert(stated);
    }
    found
}

/// Whether the account signs in to another tenant or is a guest, `None` when Microsoft Graph left
/// that out. An account created before guests existed has a user type of null and is a member.
fn external(user: &Value) -> Option<bool> {
    let marked = user["userPrincipalName"]
        .as_str()
        .is_some_and(|name| name.contains(EXTERNAL_USER_MARK));
    if marked {
        return Some(true);
    }
    match user.get("userType")? {
        Value::Null => Some(false),
        Value::String(kind) if kind.eq_ignore_ascii_case("Guest") => Some(true),
        Value::String(kind) if kind.eq_ignore_ascii_case("Member") => Some(false),
        _ => None,
    }
}

fn standing(
    id: &str,
    user: &Value,
    excluded: &BTreeSet<String>,
    report: &BTreeMap<String, Registration>,
) -> Standing {
    let enabled = user["accountEnabled"].as_bool();
    if enabled == Some(false) {
        return Standing::Disabled;
    }
    let external = external(user);
    if external == Some(true) {
        return Standing::Guest;
    }
    if excluded.contains(id) {
        return Standing::Excluded;
    }
    if enabled.is_none() {
        return Standing::Undecided("Microsoft did not state whether the account is enabled");
    }
    if external.is_none() {
        return Standing::Undecided("Microsoft did not state whether the account is a guest");
    }
    match report.get(id) {
        None => Standing::NotInReport,
        Some(Registration {
            capable: Some(true),
            ..
        }) => Standing::Capable,
        Some(Registration {
            capable: Some(false),
            registered,
        }) => Standing::NotCapable {
            registered: *registered,
        },
        Some(_) => {
            Standing::Undecided("Microsoft did not state whether the account is MFA capable")
        }
    }
}

struct Account<'a> {
    id: String,
    name: &'a str,
    standing: Standing,
}

impl Account<'_> {
    /// The observation that names the account, for the ones a reader has to know of.
    fn observation(&self, observed_at: DateTime<Utc>) -> Option<Observation> {
        let name = self.name;
        let (kind, label, detail) = match self.standing {
            Standing::NotCapable {
                registered: Some(true),
            } => (
                "failing",
                "MFA not usable",
                format!("{name} registered a method, but the tenant's policy does not allow it."),
            ),
            Standing::NotCapable {
                registered: Some(false),
            } => (
                "failing",
                "MFA not set up",
                format!("{name} has registered no method for MFA."),
            ),
            Standing::NotCapable { registered: None } => (
                "failing",
                "Not MFA capable",
                format!(
                    "{name} is not MFA capable. Microsoft did not state whether it registered a method."
                ),
            ),
            Standing::Undecided(why) => (
                "undecided",
                "Undecided",
                format!("{name} is not judged: {why}."),
            ),
            Standing::NotInReport => (
                "undecided",
                "Undecided",
                format!("{name} is not judged: the registration report does not list the account."),
            ),
            Standing::Excluded => (
                "excluded",
                "Excluded account",
                format!("{name} is left out by this workspace's settings."),
            ),
            Standing::Capable | Standing::Disabled | Standing::Guest => return None,
        };
        Some(Observation {
            key: format!("{kind}-user-{}", self.id),
            label: label.to_owned(),
            detail,
            source: format!("{REGISTRATION_SOURCE}, account {}", self.id),
            observed_at,
        })
    }
}

fn gap_detail(what: &str, access: &str, error: SourceError) -> String {
    let why = match error {
        SourceError::Refused | SourceError::NoPrivilegedIdentityManagement => {
            return format!("Microsoft Graph did not allow {what} to be read. It needs {access}.");
        }
        SourceError::NoToken | SourceError::Unauthorized => {
            "Microsoft Entra ID refused the app registration's credential"
        }
        SourceError::RateLimited => "Microsoft Graph limited the requests of this run",
        SourceError::PaginationGap => "the list stopped before its last page",
        SourceError::ResponseTooLarge => "an answer was larger than this server accepts",
        SourceError::NotFound | SourceError::Unavailable => "Microsoft Graph did not answer",
    };
    format!("Microsoft Graph did not give {what} in full: {why}.")
}

/// The check over one read of the tenant's users and one of its registration report.
pub fn result(
    config: &Config,
    users: &Listing,
    report: &Listing,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let fact = |key: &str, label: &str, detail: String, source: &str| Observation {
        key: key.to_owned(),
        label: label.to_owned(),
        detail,
        source: source.to_owned(),
        observed_at: finished_at,
    };
    let excluded = excluded_ids(settings);
    let registered = registrations(report);
    let observed_any = !(users.items.is_empty() && report.items.is_empty());
    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();
    let users_access = format!("{USERS} with admin consent");
    let report_access =
        format!("{AUDIT_LOG} with admin consent and a tenant with {REGISTRATION_LICENCE}");
    for (key, listing, what, access, source) in [
        (
            "evidence-gap-users",
            users,
            "the user list",
            &users_access,
            USERS_SOURCE,
        ),
        (
            "evidence-gap-registration",
            report,
            "the registration report",
            &report_access,
            REGISTRATION_SOURCE,
        ),
    ] {
        if let Some(error) = listing.gap {
            coverage = coverage.and(observed_any, error.reason());
            // Microsoft Graph refuses the report the same way without the permission and without
            // the licence, so a refusal names both.
            if source == REGISTRATION_SOURCE && error == SourceError::Refused {
                coverage = coverage.and(observed_any, CoverageReason::OutOfLicence);
            }
            facts.push(fact(
                key,
                "Evidence gap",
                gap_detail(what, access, error),
                source,
            ));
        }
    }
    let without_id = |listing: &Listing| {
        listing
            .items
            .iter()
            .filter(|item| item["id"].as_str().is_none())
            .count()
    };
    let nameless = without_id(users) + without_id(report);
    if nameless > 0 {
        coverage = coverage.and(true, CoverageReason::NotStated);
        facts.push(fact(
            "evidence-gap-ids",
            "Evidence gap",
            format!("Microsoft Graph listed {nameless} records without an ID."),
            USERS_SOURCE,
        ));
    }

    let mut accounts: Vec<Account<'_>> = users
        .items
        .iter()
        .filter_map(|user| {
            let id = user["id"].as_str()?.to_ascii_lowercase();
            Some(Account {
                standing: standing(&id, user, &excluded, &registered),
                name: user["userPrincipalName"]
                    .as_str()
                    .or(user["id"].as_str())
                    .unwrap_or_default(),
                id,
            })
        })
        .collect();
    // An account listed twice keeps its worst standing.
    accounts.sort_by(|a, b| (&a.id, a.standing).cmp(&(&b.id, b.standing)));
    accounts.dedup_by(|a, b| a.id == b.id);
    accounts.sort_by(|a, b| (a.standing, &a.id).cmp(&(b.standing, &b.id)));
    let mut counts = Counts::default();
    for account in &accounts {
        *match account.standing {
            Standing::Capable => &mut counts.capable,
            Standing::NotCapable { .. } => &mut counts.not_capable,
            Standing::Undecided(_) | Standing::NotInReport => &mut counts.undecided,
            Standing::Disabled => &mut counts.disabled,
            Standing::Guest => &mut counts.guests,
            Standing::Excluded => &mut counts.excluded,
        } += 1;
    }
    if counts.undecided > 0 && report.gap.is_none() {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }
    let outcome = counts.outcome();
    facts.push(fact(
        "summary",
        "Accounts",
        format!(
            "{} of {} judged accounts are MFA capable. Undecided: {}. Left out: {} disabled, {} guests or external accounts, {} excluded. Microsoft's report can be up to {REGISTRATION_LAG_HOURS} hours behind.",
            counts.capable,
            counts.judged(),
            counts.undecided,
            counts.disabled,
            counts.guests,
            counts.excluded,
        ),
        REGISTRATION_SOURCE,
    ));
    if users.gap.is_none() && counts.judged() + counts.undecided == 0 {
        facts.push(fact(
            "evidence-gap-nobody",
            "Evidence gap",
            "The tenant has no enabled member account that is not excluded, so nobody is judged."
                .to_owned(),
            USERS_SOURCE,
        ));
    }
    let named: Vec<Observation> = accounts
        .iter()
        // After a report that was not read in full, the gap says it for all of them.
        .filter(|account| report.gap.is_none() || account.standing != Standing::NotInReport)
        .filter_map(|account| account.observation(finished_at))
        .collect();
    let description = match settle(&coverage, outcome) {
        Outcome::Passed => "Every enabled member account that is not excluded is MFA capable.",
        Outcome::Failed => "An enabled member account is not MFA capable.",
        _ => "Not every account could be judged.",
    };
    let judged = serde_json::to_value(counts).unwrap_or_default();
    // An exception may only cover a list that is whole.
    let resources =
        (coverage.state() == CoverageState::Complete && counts.undecided == 0).then(|| {
            accounts
                .iter()
                .filter(|account| matches!(account.standing, Standing::NotCapable { .. }))
                .map(|account| {
                    FailingResource::named_or_id(
                        format!("user/{}", account.id),
                        Some(account.name),
                        &account.id,
                    )
                })
                .collect()
        });
    let result = portable::fit_check(&config.workspace, named.len(), |kept| {
        let mut observations = facts.clone();
        observations.extend(named[..kept].iter().cloned());
        if kept < named.len() {
            observations.push(fact(
                "not-listed",
                "Accounts not listed",
                format!(
                    "{} more accounts do not fit in this record. The counts include them.",
                    named.len() - kept
                ),
                REGISTRATION_SOURCE,
            ));
        }
        CheckResult::new(
            Collection {
                rule: USERS_MFA,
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
                coverage: coverage.clone(),
            },
            outcome,
            observations,
            description.to_owned(),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
    });
    portable::without_unfit_resources(&config.workspace, result.with_failing_resources(resources))
}
