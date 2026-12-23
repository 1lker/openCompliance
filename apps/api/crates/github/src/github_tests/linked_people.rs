//! Whether every member, outside collaborator and pending invitation of the organization belongs
//! to a current person on the people roster or to an approved service account.
//!
//! Reads the organization's members, outside collaborators and pending invitations (all under
//! Organization Members read) and joins them against the latest people roster an HR connector
//! recorded in [`crate::hr_roster`], never reading an HR system directly. Because GitHub's
//! organization member, outside collaborator and username-invitation endpoints do not return work
//! emails, the operator links GitHub logins to roster work emails via [`ACCOUNT_LINKS`], approves
//! non-human accounts via [`APPROVED_SERVICE_ACCOUNTS`], and sets [`LEAVER_GRACE_DAYS`] for
//! offboarding, matching the Google Workspace leaver test with no invented defaults.
//!
//! Without a complete, non-empty people roster, or when any GitHub listing cannot be read in
//! full, the result is insufficient evidence and explains why — never a pass. Each result records
//! its judged inputs and settings so offline replay reproduces the verdict without reading the
//! live roster or live settings.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    evaluate::{Account, Evaluation, Gap, Source, unread},
    owners::github_login,
    rules::ACCOUNTS_LINKED_TO_PEOPLE,
    run,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, FailingResource, Observation, Outcome, Provider, Target,
        catalog::{CatalogRule, RuleVersion},
        leavers as shared_leavers,
        portable::{self, Judge, Judged},
    },
    hr_roster::{MatchKey, Person, Recorded, Status},
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// Maximum length of an email address (RFC 5321).
const EMAIL_MAX: usize = 254;
/// Maximum length of the local part of an email address (RFC 5321).
const EMAIL_LOCAL_MAX: usize = 64;

/// Whether `email` is a well-formed work email without whitespace, control characters or `:`.
fn valid_email(email: &str) -> bool {
    if email.is_empty()
        || email.len() > EMAIL_MAX
        || !email.is_ascii()
        || email
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ':')
    {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > EMAIL_LOCAL_MAX
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
    {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Whether `entry` is one canonical `login:work_email` link without inner whitespace or extra `:`.
fn valid_account_link(entry: &str) -> bool {
    let Some((login, email)) = entry.split_once(':') else {
        return false;
    };
    github_login(login) && valid_email(email)
}

/// Links from GitHub logins to work emails on the HR people roster. Specific to the organisation,
/// so it has no default.
pub const ACCOUNT_LINKS: Parameter = Parameter {
    key: "account_links",
    label: "GitHub account links",
    description: "Links from a GitHub username to a person's work email on the people roster, written as login:work_email (for example priya-shah:priya@northwind.example). Needed because GitHub does not return work emails on member, outside collaborator or username invitation listings.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_account_link,
    name_hint: "GitHub login and work email, login:work_email",
    ignore_case: true,
};

/// Machine or service account logins approved to hold organization access without belonging to a
/// person on the people roster. Specific to the organisation, so it has no default.
pub const APPROVED_SERVICE_ACCOUNTS: Parameter = Parameter {
    key: "approved_service_accounts",
    label: "Approved service accounts",
    description: "GitHub logins of machine or service accounts approved to hold organization membership or outside collaborator access without belonging to a person on the people roster.",
    kind: Kind::Names,
    default: None,
    valid_name: github_login,
    name_hint: "GitHub username",
    ignore_case: true,
};

/// Whole days after a person's end date that a leaver's GitHub access may remain before failing.
/// Matches `google_directory::leavers::LEAVER_GRACE_DAYS` with no invented default.
pub const LEAVER_GRACE_DAYS: Parameter = Parameter {
    key: "leaver_grace_days",
    label: "Leaver grace days",
    description: "The whole days after a person's end date that the GitHub access of someone who left may remain before the test fails. 0 means the day after the end date.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ACCOUNTS_LINKED_TO_PEOPLE.id,
    parameters: &[ACCOUNT_LINKS, APPROVED_SERVICE_ACCOUNTS, LEAVER_GRACE_DAYS],
};

pub const JUDGE: Judge = Judge {
    rule_id: ACCOUNTS_LINKED_TO_PEOPLE.id,
    rule_version: ACCOUNTS_LINKED_TO_PEOPLE.version,
    judge,
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: ACCOUNTS_LINKED_TO_PEOPLE,
    resource_scope: "Every member, outside collaborator and pending invitation of the organization the GitHub App is installed on, joined against the latest people roster an HR connector recorded.",
    how_to_fix: "Remove leavers and unknown accounts from the organization, cancel stale pending invitations, and link current people's GitHub logins or approve machine accounts in this test's Settings section. When evidence is insufficient, accept the Members (read) permission for the GitHub App, connect an HR system such as Rippling and run it until its people roster is read in full, and set GitHub account links, Approved service accounts and Leaver grace days as needed.",
    versions: &[RuleVersion {
        version: ACCOUNTS_LINKED_TO_PEOPLE.version,
        why_it_matters: Some(
            "Accounts left behind when people leave can still give outsiders access to private code.",
        ),
        checks: "Lists every member, outside collaborator and pending invitation of the organization through every page with Members (read), and matches each account against the latest complete people roster recorded by an HR connector using GitHub account links (login:work_email), invitation email addresses, Approved service accounts and Leaver grace days. Names every failing account with its login or email, membership type (member, outside_collaborator, invitation) and leaving date when matched to a leaver.",
        passes_when: "All three GitHub listings and a complete, non-empty people roster were read in full, and every member, outside collaborator and pending invitation resolves unambiguously to a current person on the roster, a leaver still within the grace days, or an approved service account.",
        fails_when: "An organization member, outside collaborator or pending invitation is unmatched once the required settings are set, or is matched to a person recorded as having left once their end date plus Leaver grace days has passed.",
        insufficient_when: "The GitHub App has not been granted Members (read), any of the three listings could not be read in full, GitHub returned no members, no HR connector has recorded a people roster, the latest roster was not read in full or is empty, an account matches ambiguously or maps to an unmapped HR status or a leaver with no end date, or a required setting (GitHub account links, Approved service accounts or Leaver grace days) is unset while an account's verdict depends on it.",
    }],
};

/// One pending organization invitation as `GET /orgs/{org}/invitations` lists it.
/// https://docs.github.com/en/rest/orgs/members#list-pending-organization-invitations
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    pub id: u64,
    pub login: Option<String>,
    pub email: Option<String>,
}

/// Every organization account listing this rule reads, each through all its pages.
#[derive(Clone, Debug, PartialEq)]
pub struct OrganizationAccountsFacts {
    pub members: Source<Vec<Account>>,
    pub outside_collaborators: Source<Vec<Account>>,
    pub invitations: Source<Vec<Invitation>>,
}

/// Parses one invitation record from `GET /orgs/{org}/invitations`. An invitation must carry its
/// numeric `id` and at least one non-empty `login` or `email`; a field of an unexpected JSON type
/// makes the listing unreadable.
pub fn parse_invitation(record: &Value) -> Option<Invitation> {
    let id = record
        .get("id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)?;
    let optional_text = |field: &str| -> Option<Option<String>> {
        match record.get(field) {
            None | Some(Value::Null) => Some(None),
            Some(Value::String(text)) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    Some(None)
                } else if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    None
                } else {
                    Some(Some(trimmed.to_owned()))
                }
            }
            Some(_) => None,
        }
    };
    let login = optional_text("login")?;
    let email = optional_text("email")?;
    if login.is_none() && email.is_none() {
        return None;
    }
    Some(Invitation { id, login, email })
}

/// The kind of organization membership an account holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MembershipKind {
    Member,
    OutsideCollaborator,
    Invitation,
}

impl MembershipKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::OutsideCollaborator => "outside_collaborator",
            Self::Invitation => "invitation",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::OutsideCollaborator => "outside-collaborator",
            Self::Invitation => "invitation",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Member => "Member",
            Self::OutsideCollaborator => "Outside collaborator",
            Self::Invitation => "Pending invitation",
        }
    }
}

/// How an email address stands against the recorded HR roster snapshot.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum RosterMatch {
    /// Matched unambiguously to one `Active` or `NotStarted` person.
    Current,
    /// Matched unambiguously to one `Leaver` person, with their recorded end date (if any).
    Leaver {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end_date: Option<NaiveDate>,
    },
    /// Matched unambiguously to one person whose HR status is `Other`.
    UnmappedStatus,
    /// More than one person on the roster holds this work email.
    Ambiguous,
    /// No person on the roster holds this work email.
    NotOnRoster,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaverStanding {
    AfterGrace,
    WithinGrace,
    GraceNotSet,
    NoEndDate,
}

/// Whether `end` plus `grace` days is before `today`. A sum past the last calendar date never is.
fn due(end: NaiveDate, grace: u32, today: NaiveDate) -> bool {
    end.checked_add_days(Days::new(u64::from(grace)))
        .is_some_and(|last| last < today)
}

/// Evaluates a leaver's standing on `today` with `grace`. Matches `google_directory::leavers`.
fn still_active_leaver(
    end: Option<NaiveDate>,
    grace: Option<u32>,
    today: NaiveDate,
) -> LeaverStanding {
    match (end, grace) {
        (None, _) => LeaverStanding::NoEndDate,
        (Some(end), Some(days)) if due(end, days, today) => LeaverStanding::AfterGrace,
        (Some(_), Some(_)) => LeaverStanding::WithinGrace,
        (Some(end), None) if !due(end, 0, today) => LeaverStanding::WithinGrace,
        (Some(_), None) => LeaverStanding::GraceNotSet,
    }
}

/// What the rule established for one organization account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    LeaverAfterGrace,
    Unmatched,
    LinkedEmailNotOnRoster,
    GraceNotSet,
    SettingsNotSet {
        needs_links: bool,
        needs_service_accounts: bool,
    },
    LeaverNoEndDate,
    UnmappedStatus,
    AmbiguousRoster,
    ConflictingRoster,
    AmbiguousLink,
    ConflictingSettings,
    ConflictingIdentity,
    LeaverWithinGrace,
    ApprovedServiceAccount,
    CurrentPerson,
}

impl Standing {
    fn failed(self) -> bool {
        matches!(
            self,
            Self::LeaverAfterGrace | Self::Unmatched | Self::LinkedEmailNotOnRoster
        )
    }

    fn undecided(self) -> bool {
        matches!(
            self,
            Self::GraceNotSet
                | Self::SettingsNotSet { .. }
                | Self::LeaverNoEndDate
                | Self::UnmappedStatus
                | Self::AmbiguousRoster
                | Self::ConflictingRoster
                | Self::AmbiguousLink
                | Self::ConflictingSettings
                | Self::ConflictingIdentity
        )
    }

    /// Sort rank for recorded observations: failures first, then undecided, then passing.
    fn rank(self) -> u8 {
        if self.failed() {
            0
        } else if self.undecided() {
            1
        } else if self == Self::LeaverWithinGrace {
            2
        } else if self == Self::ApprovedServiceAccount {
            3
        } else {
            4
        }
    }
}

/// One login-only account group matched via `account_links`, as recorded for offline replay.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LinkedLogin {
    login: String,
    email: String,
    roster: RosterMatch,
    count: usize,
}

/// One pending invitation carrying both `login` and `email`, as recorded for offline replay.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DualInvitation {
    login: String,
    email: String,
    roster: RosterMatch,
    count: usize,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Overflow `linked_logins` omitted when a large account listing would exceed
/// `portable::MAX_BYTES`, summarized by roster standing so offline replay reproduces the verdict
/// (including grace days).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OmittedLinked {
    /// Distinct linked logins omitted from `linked_logins`.
    logins: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    current: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    not_on_roster: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    leavers: BTreeMap<NaiveDate, usize>,
    #[serde(default, skip_serializing_if = "is_zero")]
    undecided: usize,
}

impl OmittedLinked {
    fn is_empty(&self) -> bool {
        self.logins == 0
            && self.current == 0
            && self.not_on_roster == 0
            && self.leavers.is_empty()
            && self.undecided == 0
    }

    fn total_accounts(&self) -> Option<usize> {
        self.current
            .checked_add(self.not_on_roster)
            .and_then(|acc| acc.checked_add(self.undecided))
            .and_then(|acc| {
                self.leavers
                    .values()
                    .try_fold(acc, |sum, &count| sum.checked_add(count))
            })
    }

    fn consistent(&self) -> bool {
        self.logins > 0
            && self.leavers.values().all(|&count| count > 0)
            && self
                .total_accounts()
                .is_some_and(|accounts| accounts >= self.logins)
    }
}

/// Overflow `dual_invitations` omitted when a large invitation listing would exceed
/// `portable::MAX_BYTES`, summarized by evaluated category so offline replay reproduces the
/// verdict.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OmittedDualInvitations {
    #[serde(default, skip_serializing_if = "is_zero")]
    current: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    service_account: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    unmatched: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    leavers: BTreeMap<NaiveDate, usize>,
    #[serde(default, skip_serializing_if = "is_zero")]
    waiting_service_accounts: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    undecided: usize,
}

impl OmittedDualInvitations {
    fn is_empty(&self) -> bool {
        self.current == 0
            && self.service_account == 0
            && self.unmatched == 0
            && self.leavers.is_empty()
            && self.waiting_service_accounts == 0
            && self.undecided == 0
    }

    fn total_accounts(&self) -> Option<usize> {
        self.current
            .checked_add(self.service_account)
            .and_then(|acc| acc.checked_add(self.unmatched))
            .and_then(|acc| acc.checked_add(self.waiting_service_accounts))
            .and_then(|acc| acc.checked_add(self.undecided))
            .and_then(|acc| {
                self.leavers
                    .values()
                    .try_fold(acc, |sum, &count| sum.checked_add(count))
            })
    }

    fn consistent(&self) -> bool {
        self.leavers.values().all(|&count| count > 0)
            && (self.service_account == 0 || self.waiting_service_accounts == 0)
            && self.total_accounts().is_some_and(|accounts| accounts > 0)
    }
}

/// What the rule judged, compactly recorded so offline replay re-evaluates the outcome strictly
/// from recorded inputs, recorded settings and `finished_at` without touching the live roster.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LinkedPeopleInputs {
    sources_complete: bool,
    email_current: usize,
    email_unmatched: usize,
    email_leavers: BTreeMap<NaiveDate, usize>,
    email_undecided: usize,
    linked_logins: Vec<LinkedLogin>,
    dual_invitations: Vec<DualInvitation>,
    unlinked_logins: Vec<String>,
    conflicting_logins: Vec<String>,
    /// Overflow `linked_logins` compacted when the full record would exceed `portable::MAX_BYTES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    omitted_linked: Option<OmittedLinked>,
    /// Overflow `dual_invitations` compacted when the full record would exceed
    /// `portable::MAX_BYTES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    omitted_dual_invitations: Option<OmittedDualInvitations>,
    /// Overflow approved service account logins omitted from `unlinked_logins` so the record fits
    /// `portable::MAX_BYTES`.
    #[serde(default, skip_serializing_if = "is_zero")]
    omitted_service_accounts: usize,
    /// Overflow unmatched logins omitted from `unlinked_logins` when both `account_links` and
    /// `approved_service_accounts` are set.
    #[serde(default, skip_serializing_if = "is_zero")]
    omitted_unlinked_unmatched: usize,
    /// Overflow unlinked logins omitted from `unlinked_logins` while `account_links` or
    /// `approved_service_accounts` is unset.
    #[serde(default, skip_serializing_if = "is_zero")]
    omitted_unlinked_waiting: usize,
    /// Overflow conflicting logins omitted from `conflicting_logins` so the record fits
    /// `portable::MAX_BYTES`.
    #[serde(default, skip_serializing_if = "is_zero")]
    omitted_conflicting: usize,
    /// SHA-256 hex digest of the recorded `account_links` and `approved_service_accounts` settings
    /// whenever any login-bearing list was compacted; absent when nothing was omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    omitted_settings_digest: Option<String>,
    /// Conflicting HR records omitted from a composed multi-HR roster; any non-zero count prevents
    /// a false pass and replays offline as undecided while preserving `Failed`.
    #[serde(default, skip_serializing_if = "is_zero")]
    hr_roster_conflicts: usize,
}

fn is_normalized_token(value: &str) -> bool {
    !value.is_empty()
        && value == value.trim()
        && value == value.to_ascii_lowercase()
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn strictly_sorted_unique<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

impl LinkedPeopleInputs {
    fn has_omitted(&self) -> bool {
        self.omitted_linked.is_some()
            || self.omitted_dual_invitations.is_some()
            || self.omitted_service_accounts > 0
            || self.omitted_unlinked_unmatched > 0
            || self.omitted_unlinked_waiting > 0
            || self.omitted_conflicting > 0
    }

    /// Whether one complete run could produce these inputs, using checked arithmetic throughout.
    fn consistent(&self) -> bool {
        if !self.sources_complete {
            return self.email_current == 0
                && self.email_unmatched == 0
                && self.email_leavers.is_empty()
                && self.email_undecided == 0
                && self.linked_logins.is_empty()
                && self.dual_invitations.is_empty()
                && self.unlinked_logins.is_empty()
                && self.conflicting_logins.is_empty()
                && !self.has_omitted()
                && self.omitted_settings_digest.is_none()
                && self.hr_roster_conflicts == 0;
        }
        let digest_ok = if self.has_omitted() {
            self.omitted_settings_digest
                .as_deref()
                .is_some_and(is_sha256_hex)
        } else {
            self.omitted_settings_digest.is_none()
        };
        if !digest_ok {
            return false;
        }
        if self.omitted_unlinked_unmatched > 0 && self.omitted_unlinked_waiting > 0 {
            return false;
        }
        if let Some(omitted) = &self.omitted_linked
            && !omitted.consistent()
        {
            return false;
        }
        if let Some(omitted) = &self.omitted_dual_invitations
            && !omitted.consistent()
        {
            return false;
        }
        if !self.email_leavers.values().all(|&count| count > 0) {
            return false;
        }
        if !self.linked_logins.iter().all(|entry| {
            entry.count > 0
                && is_normalized_token(&entry.login)
                && github_login(&entry.login)
                && is_normalized_token(&entry.email)
                && valid_email(&entry.email)
        }) || !self
            .linked_logins
            .windows(2)
            .all(|pair| pair[0].login < pair[1].login)
        {
            return false;
        }
        if !self.dual_invitations.iter().all(|entry| {
            entry.count > 0
                && is_normalized_token(&entry.login)
                && is_normalized_token(&entry.email)
        }) || !self
            .dual_invitations
            .windows(2)
            .all(|pair| (&pair[0].login, &pair[0].email) < (&pair[1].login, &pair[1].email))
        {
            return false;
        }
        if !self
            .unlinked_logins
            .iter()
            .map(String::as_str)
            .all(is_normalized_token)
            || !strictly_sorted_unique(&self.unlinked_logins)
        {
            return false;
        }
        if !self
            .conflicting_logins
            .iter()
            .all(|login| is_normalized_token(login) && github_login(login))
            || !strictly_sorted_unique(&self.conflicting_logins)
        {
            return false;
        }
        // Login-only buckets must be pairwise disjoint.
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for login in self
            .linked_logins
            .iter()
            .map(|entry| entry.login.as_str())
            .chain(self.unlinked_logins.iter().map(String::as_str))
            .chain(self.conflicting_logins.iter().map(String::as_str))
        {
            if !seen.insert(login) {
                return false;
            }
        }
        let omitted_linked_accounts = match &self.omitted_linked {
            Some(omitted) => match omitted.total_accounts() {
                Some(accounts) => accounts,
                None => return false,
            },
            None => 0,
        };
        let omitted_dual_accounts = match &self.omitted_dual_invitations {
            Some(omitted) => match omitted.total_accounts() {
                Some(accounts) => accounts,
                None => return false,
            },
            None => 0,
        };
        // Every GitHub organization has at least one member (a login-only account).
        let login_accounts = self
            .linked_logins
            .iter()
            .try_fold(0usize, |acc, entry| acc.checked_add(entry.count))
            .and_then(|acc| acc.checked_add(omitted_linked_accounts))
            .and_then(|acc| acc.checked_add(self.unlinked_logins.len()))
            .and_then(|acc| acc.checked_add(self.omitted_service_accounts))
            .and_then(|acc| acc.checked_add(self.omitted_unlinked_unmatched))
            .and_then(|acc| acc.checked_add(self.omitted_unlinked_waiting))
            .and_then(|acc| acc.checked_add(self.conflicting_logins.len()))
            .and_then(|acc| acc.checked_add(self.omitted_conflicting));
        let Some(login_accounts) = login_accounts.filter(|&count| count > 0) else {
            return false;
        };
        let total = self
            .email_current
            .checked_add(self.email_unmatched)
            .and_then(|acc| acc.checked_add(self.email_undecided))
            .and_then(|acc| {
                self.email_leavers
                    .values()
                    .try_fold(acc, |sum, &count| sum.checked_add(count))
            })
            .and_then(|acc| {
                self.dual_invitations
                    .iter()
                    .try_fold(acc, |sum, entry| sum.checked_add(entry.count))
            })
            .and_then(|acc| acc.checked_add(omitted_dual_accounts))
            .and_then(|acc| acc.checked_add(login_accounts))
            .and_then(|acc| acc.checked_add(self.hr_roster_conflicts));
        total.is_some_and(|count| count > 0)
    }
}

/// Parsed operator settings for one run or offline replay.
struct ParsedSettings {
    links: Option<BTreeMap<String, Vec<String>>>,
    service_accounts: Option<BTreeSet<String>>,
    grace: Option<u32>,
}

impl ParsedSettings {
    fn from_settings(settings: &Settings) -> Self {
        let links = settings.names(ACCOUNT_LINKS.key).map(|entries| {
            let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for entry in entries {
                if let Some((login, email)) = entry.trim().split_once(':') {
                    let login = login.to_ascii_lowercase();
                    let email = email.to_ascii_lowercase();
                    let list = map.entry(login).or_default();
                    if !list.contains(&email) {
                        list.push(email);
                    }
                }
            }
            for list in map.values_mut() {
                list.sort();
            }
            map
        });
        let service_accounts = settings.names(APPROVED_SERVICE_ACCOUNTS.key).map(|names| {
            names
                .into_iter()
                .map(|name| name.trim().to_ascii_lowercase())
                .collect()
        });
        let grace = settings.days(LEAVER_GRACE_DAYS.key).map(u32::from);
        Self {
            links,
            service_accounts,
            grace,
        }
    }
}

/// Canonical SHA-256 hex digest of `account_links` and `approved_service_accounts` (excluding
/// `leaver_grace_days` so grace-day replay edits still evaluate against recorded leaver dates).
fn links_and_services_digest(parsed: &ParsedSettings) -> String {
    let payload =
        serde_json::to_vec(&(&parsed.links, &parsed.service_accounts)).unwrap_or_default();
    open_compliance_core::canonical_json::sha256_hex(&payload)
}

fn apply_roster(
    roster: RosterMatch,
    grace: Option<u32>,
    today: NaiveDate,
    failed: &mut bool,
    undecided: &mut bool,
) {
    match roster {
        RosterMatch::Current => {}
        RosterMatch::NotOnRoster => *failed = true,
        RosterMatch::Ambiguous | RosterMatch::UnmappedStatus => *undecided = true,
        RosterMatch::Leaver { end_date } => match still_active_leaver(end_date, grace, today) {
            LeaverStanding::AfterGrace => *failed = true,
            LeaverStanding::WithinGrace => {}
            LeaverStanding::GraceNotSet | LeaverStanding::NoEndDate => *undecided = true,
        },
    }
}

/// Computes the outcome strictly from `inputs`, `settings` and `today`. Returns `None` when
/// `settings` introduces a link target that is not present in the recorded roster snapshot,
/// removes a recorded conflict without an independent roster snapshot, or disagrees with
/// compacted omitted-list counts.
fn decide_inputs(
    inputs: &LinkedPeopleInputs,
    settings: &Settings,
    today: NaiveDate,
) -> Option<Outcome> {
    if !inputs.sources_complete {
        return Some(Outcome::InsufficientEvidence);
    }
    let parsed = ParsedSettings::from_settings(settings);
    if inputs.has_omitted()
        && inputs.omitted_settings_digest.as_deref()
            != Some(links_and_services_digest(&parsed).as_str())
    {
        return None;
    }

    let mut failed = inputs.email_unmatched > 0;
    let mut undecided = inputs.email_undecided > 0 || inputs.hr_roster_conflicts > 0;

    for &end_date in inputs.email_leavers.keys() {
        apply_roster(
            RosterMatch::Leaver {
                end_date: Some(end_date),
            },
            parsed.grace,
            today,
            &mut failed,
            &mut undecided,
        );
    }

    for login in &inputs.conflicting_logins {
        let linked = parsed.links.as_ref().and_then(|map| map.get(login));
        let is_service = parsed
            .service_accounts
            .as_ref()
            .is_some_and(|set| set.contains(login));
        let still_conflicting =
            linked.is_some_and(|emails| emails.len() > 1) || (linked.is_some() && is_service);
        if !still_conflicting {
            return None;
        }
        undecided = true;
    }

    for entry in &inputs.linked_logins {
        let linked = parsed.links.as_ref().and_then(|map| map.get(&entry.login));
        let is_service = parsed
            .service_accounts
            .as_ref()
            .is_some_and(|set| set.contains(&entry.login));
        match linked {
            Some(emails) if is_service || emails.len() > 1 => undecided = true,
            Some(emails) if emails.len() == 1 && emails[0] == entry.email => {
                apply_roster(
                    entry.roster,
                    parsed.grace,
                    today,
                    &mut failed,
                    &mut undecided,
                );
            }
            Some(_) => return None,
            None => {
                if is_service {
                    // Approved as a service account.
                } else if parsed.links.is_none() || parsed.service_accounts.is_none() {
                    undecided = true;
                } else {
                    failed = true;
                }
            }
        }
    }

    for login in &inputs.unlinked_logins {
        if parsed
            .links
            .as_ref()
            .is_some_and(|map| map.contains_key(login))
        {
            return None;
        }
        let is_service = parsed
            .service_accounts
            .as_ref()
            .is_some_and(|set| set.contains(login));
        if is_service {
            // Approved as a service account.
        } else if parsed.links.is_none() || parsed.service_accounts.is_none() {
            undecided = true;
        } else {
            failed = true;
        }
    }

    for entry in &inputs.dual_invitations {
        let linked = parsed.links.as_ref().and_then(|map| map.get(&entry.login));
        let is_service = parsed
            .service_accounts
            .as_ref()
            .is_some_and(|set| set.contains(&entry.login));
        let conflict = (linked.is_some() && is_service)
            || linked.is_some_and(|emails| emails.len() > 1 || emails[0] != entry.email)
            || (is_service && entry.roster != RosterMatch::NotOnRoster);
        if conflict {
            undecided = true;
        } else if is_service {
            // Approved as a service account.
        } else if entry.roster != RosterMatch::NotOnRoster {
            apply_roster(
                entry.roster,
                parsed.grace,
                today,
                &mut failed,
                &mut undecided,
            );
        } else if linked.is_none() && parsed.service_accounts.is_none() {
            undecided = true;
        } else {
            failed = true;
        }
    }

    let listed_login_only: BTreeSet<&str> = inputs
        .linked_logins
        .iter()
        .map(|entry| entry.login.as_str())
        .chain(inputs.unlinked_logins.iter().map(String::as_str))
        .chain(inputs.conflicting_logins.iter().map(String::as_str))
        .collect();

    if let Some(omitted) = &inputs.omitted_linked {
        let links = parsed.links.as_ref()?;
        let available_unique_links = links
            .iter()
            .filter(|(login, emails)| {
                emails.len() == 1
                    && !parsed
                        .service_accounts
                        .as_ref()
                        .is_some_and(|set| set.contains(login.as_str()))
                    && !listed_login_only.contains(login.as_str())
            })
            .count();
        if available_unique_links < omitted.logins {
            return None;
        }
        if omitted.not_on_roster > 0 {
            failed = true;
        }
        if omitted.undecided > 0 {
            undecided = true;
        }
        for &end_date in omitted.leavers.keys() {
            apply_roster(
                RosterMatch::Leaver {
                    end_date: Some(end_date),
                },
                parsed.grace,
                today,
                &mut failed,
                &mut undecided,
            );
        }
    }

    if inputs.omitted_service_accounts > 0 {
        let services = parsed.service_accounts.as_ref()?;
        let available_services = services
            .iter()
            .filter(|login| {
                !parsed
                    .links
                    .as_ref()
                    .is_some_and(|map| map.contains_key(login.as_str()))
                    && !listed_login_only.contains(login.as_str())
            })
            .count();
        if available_services < inputs.omitted_service_accounts {
            return None;
        }
    }

    if inputs.omitted_unlinked_unmatched > 0 {
        if parsed.links.is_none() || parsed.service_accounts.is_none() {
            return None;
        }
        failed = true;
    }

    if inputs.omitted_unlinked_waiting > 0 {
        if parsed.links.is_some() && parsed.service_accounts.is_some() {
            return None;
        }
        undecided = true;
    }

    if inputs.omitted_conflicting > 0 {
        let links = parsed.links.as_ref()?;
        let available_conflicts = links
            .iter()
            .filter(|(login, emails)| {
                (emails.len() > 1
                    || parsed
                        .service_accounts
                        .as_ref()
                        .is_some_and(|set| set.contains(login.as_str())))
                    && !listed_login_only.contains(login.as_str())
            })
            .count();
        if available_conflicts < inputs.omitted_conflicting {
            return None;
        }
        undecided = true;
    }

    if let Some(omitted) = &inputs.omitted_dual_invitations {
        if omitted.service_account > 0
            && parsed
                .service_accounts
                .as_ref()
                .is_none_or(BTreeSet::is_empty)
        {
            return None;
        }
        if omitted.waiting_service_accounts > 0 && parsed.service_accounts.is_some() {
            return None;
        }
        if omitted.unmatched > 0 {
            failed = true;
        }
        if omitted.waiting_service_accounts > 0 || omitted.undecided > 0 {
            undecided = true;
        }
        for &end_date in omitted.leavers.keys() {
            apply_roster(
                RosterMatch::Leaver {
                    end_date: Some(end_date),
                },
                parsed.grace,
                today,
                &mut failed,
                &mut undecided,
            );
        }
    }

    Some(if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    })
}

/// Offline replay judge: validates recorded settings conformance and input integrity, then
/// recomputes the verdict strictly from the recorded bundle without touching live state.
fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<LinkedPeopleInputs>(judged.judged.clone())
        .ok()
        .filter(LinkedPeopleInputs::consistent)?;
    decide_inputs(&inputs, &judged.settings, judged.finished_at.date_naive())
}

fn fact(key: String, label: &str, detail: String) -> (String, String, String) {
    (key, label.to_owned(), detail)
}

fn roster_fact(recorded: &Recorded) -> (String, String, String) {
    let source = recorded.source_label();
    let as_of = recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC");
    if !recorded.roster.complete {
        let detail = if recorded.roster.sources.len() >= 2 {
            let incomplete =
                crate::hr_roster::format_provider_names(&recorded.incomplete_providers());
            format!("Read from {source} on {as_of}, not in full (incomplete: {incomplete}).")
        } else {
            format!("Read from {source} on {as_of}, not in full.")
        };
        return fact("roster".to_owned(), "People roster", detail);
    }
    let current = recorded
        .roster
        .people
        .iter()
        .filter(|person| matches!(person.status, Status::Active | Status::NotStarted))
        .count();
    let leavers = recorded
        .roster
        .people
        .iter()
        .filter(|person| person.status == Status::Leaver)
        .count();
    let detail = if recorded.roster.conflicts.is_empty() {
        format!(
            "Read from {source} on {as_of}: {} people ({current} current, {leavers} recorded as having left).",
            recorded.roster.people.len(),
        )
    } else {
        let conflicts = recorded.roster.conflicts.len();
        format!(
            "Read from {source} on {as_of}: {} people ({current} current, {leavers} recorded as having left), and {conflicts} conflicting HR {}.",
            recorded.roster.people.len(),
            if conflicts == 1 { "record" } else { "records" },
        )
    };
    fact("roster".to_owned(), "People roster", detail)
}

fn roster_gap_fact(roster: crate::hr_roster::LatestRef<'_>) -> (String, String, String) {
    let detail = match roster {
        crate::hr_roster::LatestRef::None => "No HR connector has read a people roster for this workspace yet. Connect an HR system such as Rippling, run it, and run this check again.".to_owned(),
        crate::hr_roster::LatestRef::Multiple(providers) => {
            crate::hr_roster::multiple_sources_detail(providers)
        }
        crate::hr_roster::LatestRef::One(recorded) if !recorded.roster.complete => {
            if !recorded.roster.sources.is_empty() {
                crate::hr_roster::incomplete_roster_detail(recorded)
            } else {
                format!(
                    "The latest people roster, read from {} on {}, was not read in full, so accounts cannot be judged. Run {} again once it can read the whole roster, and run this check again.",
                    crate::hr_roster::source_name(recorded.provider),
                    recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                    crate::hr_roster::source_name(recorded.provider),
                )
            }
        }
        crate::hr_roster::LatestRef::One(recorded) => {
            let source = recorded.source_label();
            format!(
                "The latest people roster, read from {source} on {}, is empty, so accounts cannot be judged. Sync people into {source} and run this check again.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
            )
        }
    };
    fact("evidence-gap-roster".to_owned(), "Evidence gap", detail)
}

fn valid_raw_token(text: &str) -> bool {
    let trimmed = text.trim();
    !trimmed.is_empty() && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn valid_account_record(account: &Account) -> bool {
    account.id > 0 && valid_raw_token(&account.login)
}

fn valid_invitation_record(invitation: &Invitation) -> bool {
    if invitation.id == 0 {
        return false;
    }
    let login_ok = invitation.login.as_deref().map(valid_raw_token);
    let email_ok = invitation.email.as_deref().map(valid_raw_token);
    matches!(
        (login_ok, email_ok),
        (Some(true), None | Some(true)) | (None, Some(true))
    )
}

fn dedup_accounts(listed: &[Account]) -> Vec<&Account> {
    let mut by_id = BTreeMap::new();
    for account in listed {
        by_id.entry(account.id).or_insert(account);
    }
    by_id.into_values().collect()
}

fn dedup_invitations(listed: &[Invitation]) -> Vec<&Invitation> {
    let mut by_id = BTreeMap::new();
    for invitation in listed {
        by_id.entry(invitation.id).or_insert(invitation);
    }
    by_id.into_values().collect()
}

struct EvaluatedAccount<'a, 'b> {
    kind: MembershipKind,
    id: u64,
    login: Option<&'a str>,
    email: Option<&'a str>,
    linked_email: Option<String>,
    person: Option<&'b Person>,
    standing: Standing,
}

impl EvaluatedAccount<'_, '_> {
    fn display_identity(&self) -> String {
        match (self.login, self.email) {
            (Some(login), Some(email)) => format!("{login} / {email}"),
            (Some(login), None) => login.to_owned(),
            (None, Some(email)) => email.to_owned(),
            (None, None) => format!("ID {}", self.id),
        }
    }

    fn observation(
        &self,
        source: &str,
        fallback_provider: Provider,
        grace: Option<u32>,
        today: NaiveDate,
    ) -> (String, String, String) {
        let identity = self.display_identity();
        let membership = self.kind.as_str();
        let id = self.id;
        let person_summary = |person: &Person| {
            let person_source = person.source_label(fallback_provider);
            match person.work_email.as_deref() {
                Some(email) if !email.trim().is_empty() => {
                    format!("{person_source} person {} ({})", person.id, email.trim())
                }
                _ => format!("{person_source} person {}", person.id),
            }
        };
        let (label, detail) = match self.standing {
            Standing::LeaverAfterGrace => {
                let person = self.person;
                let left = person.and_then(|person| person.end_date).map_or_else(
                    || "unknown date".to_owned(),
                    |end| end.format("%Y-%m-%d").to_string(),
                );
                let days_past = person
                    .and_then(|person| person.end_date)
                    .map_or(0, |end| today.signed_duration_since(end).num_days());
                let who = person.map_or_else(|| "a leaver".to_owned(), person_summary);
                (
                    format!("{} belongs to a leaver", self.kind.label()),
                    format!(
                        "{identity} (ID {id}, {membership}) is matched to {who}, who left on {left} ({days_past} days ago, past the {} grace days).",
                        grace.unwrap_or_default(),
                    ),
                )
            }
            Standing::Unmatched => (
                format!("Unmatched {}", membership.replace('_', " ")),
                format!(
                    "{identity} (ID {id}, {membership}) is not matched to any person on the {source} people roster and is not on {}.",
                    APPROVED_SERVICE_ACCOUNTS.label,
                ),
            ),
            Standing::LinkedEmailNotOnRoster => (
                format!("Unmatched {}", membership.replace('_', " ")),
                format!(
                    "{identity} (ID {id}, {membership}) is linked to {}, which is not on the {source} people roster.",
                    self.linked_email.as_deref().unwrap_or("an unknown email"),
                ),
            ),
            Standing::GraceNotSet => {
                let left = self.person.and_then(|person| person.end_date).map_or_else(
                    || "unknown date".to_owned(),
                    |end| end.format("%Y-%m-%d").to_string(),
                );
                let who = self
                    .person
                    .map_or_else(|| "a leaver".to_owned(), person_summary);
                (
                    format!("Undecided {}", membership.replace('_', " ")),
                    format!(
                        "{identity} (ID {id}, {membership}) is matched to {who}, who left on {left}, and {} is not set.",
                        LEAVER_GRACE_DAYS.label,
                    ),
                )
            }
            Standing::SettingsNotSet {
                needs_links,
                needs_service_accounts,
            } => {
                let missing = match (needs_links, needs_service_accounts) {
                    (true, true) => {
                        format!(
                            "{} and {}",
                            ACCOUNT_LINKS.label, APPROVED_SERVICE_ACCOUNTS.label
                        )
                    }
                    (true, false) => ACCOUNT_LINKS.label.to_owned(),
                    (false, true) => APPROVED_SERVICE_ACCOUNTS.label.to_owned(),
                    (false, false) => "required settings".to_owned(),
                };
                let verb = if needs_links && needs_service_accounts {
                    "are"
                } else {
                    "is"
                };
                (
                    format!("Undecided {}", membership.replace('_', " ")),
                    format!(
                        "{identity} (ID {id}, {membership}) cannot be judged while {missing} {verb} not set."
                    ),
                )
            }
            Standing::LeaverNoEndDate => {
                let who = self
                    .person
                    .map_or_else(|| "a leaver".to_owned(), person_summary);
                (
                    format!("Undecided {}", membership.replace('_', " ")),
                    format!(
                        "{identity} (ID {id}, {membership}) is matched to {who}, who is recorded as having left with no end date."
                    ),
                )
            }
            Standing::UnmappedStatus => {
                let who = self
                    .person
                    .map_or_else(|| "a person".to_owned(), person_summary);
                let status = self
                    .person
                    .map_or("unknown", |person| person.source_status.as_str());
                (
                    format!("Undecided {}", membership.replace('_', " ")),
                    format!(
                        "{identity} (ID {id}, {membership}) is matched to {who}, whose HR status ({status}) is neither current nor a leaver."
                    ),
                )
            }
            Standing::AmbiguousRoster => (
                format!("Undecided {}", membership.replace('_', " ")),
                format!(
                    "{identity} (ID {id}, {membership}) matches more than one person on the {source} people roster."
                ),
            ),
            Standing::ConflictingRoster => (
                format!("Undecided {}", membership.replace('_', " ")),
                format!(
                    "{identity} (ID {id}, {membership}) is matched to {}, whose records conflict across connected HR sources ({source}), so this account cannot be judged.",
                    self.linked_email
                        .as_deref()
                        .or(self.email)
                        .unwrap_or("a conflicting HR work email"),
                ),
            ),
            Standing::AmbiguousLink => (
                format!("Undecided {}", membership.replace('_', " ")),
                format!(
                    "{identity} (ID {id}, {membership}) appears more than once in {} with different emails.",
                    ACCOUNT_LINKS.label,
                ),
            ),
            Standing::ConflictingSettings => (
                format!("Undecided {}", membership.replace('_', " ")),
                format!(
                    "{identity} (ID {id}, {membership}) is listed in both {} and {}.",
                    ACCOUNT_LINKS.label, APPROVED_SERVICE_ACCOUNTS.label,
                ),
            ),
            Standing::ConflictingIdentity => (
                format!("Undecided {}", membership.replace('_', " ")),
                format!(
                    "{identity} (ID {id}, {membership}) has conflicting login and invitation email identities."
                ),
            ),
            Standing::LeaverWithinGrace => {
                let left = self.person.and_then(|person| person.end_date).map_or_else(
                    || "unknown date".to_owned(),
                    |end| end.format("%Y-%m-%d").to_string(),
                );
                let who = self
                    .person
                    .map_or_else(|| "a leaver".to_owned(), person_summary);
                (
                    format!("{} within leaver grace", self.kind.label()),
                    format!(
                        "{identity} (ID {id}, {membership}) is matched to {who}, who left on {left}; the end date plus grace days has not passed."
                    ),
                )
            }
            Standing::ApprovedServiceAccount => (
                format!(
                    "Approved service account ({})",
                    membership.replace('_', " ")
                ),
                format!(
                    "{identity} (ID {id}, {membership}) is on {}.",
                    APPROVED_SERVICE_ACCOUNTS.label,
                ),
            ),
            Standing::CurrentPerson => {
                let who = self
                    .person
                    .map_or_else(|| "a current person".to_owned(), person_summary);
                let note = if self
                    .person
                    .is_some_and(|person| person.status == Status::NotStarted)
                {
                    " (not yet started)"
                } else {
                    ""
                };
                (
                    format!("{} linked to current person", self.kind.label()),
                    format!("{identity} (ID {id}, {membership}) is matched to {who}{note}."),
                )
            }
        };
        (
            format!("account-{}-{}-{id}", self.standing.rank(), self.kind.key()),
            label,
            detail,
        )
    }
}

fn roster_standing(
    roster: RosterMatch,
    grace: Option<u32>,
    today: NaiveDate,
    linked_via_setting: bool,
) -> Standing {
    match roster {
        RosterMatch::Current => Standing::CurrentPerson,
        RosterMatch::NotOnRoster => {
            if linked_via_setting {
                Standing::LinkedEmailNotOnRoster
            } else {
                Standing::Unmatched
            }
        }
        RosterMatch::Ambiguous => Standing::AmbiguousRoster,
        RosterMatch::UnmappedStatus => Standing::UnmappedStatus,
        RosterMatch::Leaver { end_date } => match still_active_leaver(end_date, grace, today) {
            LeaverStanding::AfterGrace => Standing::LeaverAfterGrace,
            LeaverStanding::WithinGrace => Standing::LeaverWithinGrace,
            LeaverStanding::GraceNotSet => Standing::GraceNotSet,
            LeaverStanding::NoEndDate => Standing::LeaverNoEndDate,
        },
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
        ACCOUNTS_LINKED_TO_PEOPLE,
        target,
        Evaluation {
            outcome: Outcome::InsufficientEvidence,
            gaps: vec![Gap::because(CoverageReason::SourceUnavailable)],
            facts: vec![fact(
                "evidence-gap-export-size".to_owned(),
                "Evidence gap",
                "The check record could not fit in one portable export even after omitting every optional list, so the check could not be judged for offline replay.".to_owned(),
            )],
            named: None,
        },
        started_at,
        finished_at,
    )
    .with_judged(serde_json::to_value(LinkedPeopleInputs::default()).unwrap_or_default());
    if settings.conforms(PARAMETERS.parameters) {
        let with_recorded = base.clone().with_settings(settings.clone());
        if portable::fits(workspace, &with_recorded) {
            return with_recorded;
        }
    }
    base.with_settings(Settings::defaults(PARAMETERS.parameters))
}

fn ensure_fits(
    workspace: &str,
    target: Target,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    result: CheckResult,
) -> CheckResult {
    if portable::fits(workspace, &result) {
        result
    } else {
        export_too_large(workspace, target, settings, started_at, finished_at)
    }
}

/// Normalized key tying each evaluated account observation to the login-bearing list entry in
/// [`LinkedPeopleInputs`] that backs it, so export trimming compacts observations and judged
/// lists in lockstep.
enum AccountKey {
    LoginOnly(String),
    Dual(String, String),
    EmailOnly,
}

/// Evaluates `github.accounts-linked-to-current-people` over one run's organization account
/// listings and the latest recorded HR people roster, recording judged inputs and settings so
/// offline replay reproduces the outcome without reading live state.
pub fn result<'a>(
    workspace: &str,
    target: Target,
    accounts: &OrganizationAccountsFacts,
    roster: impl Into<crate::hr_roster::LatestRef<'a>>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let roster = roster.into();
    let single_roster = roster.single();
    let listing_specs: [(&str, &str, Result<(), Gap>); 3] = [
        (
            "members",
            "Members read",
            accounts.members.as_ref().map(|_| ()).map_err(|gap| *gap),
        ),
        (
            "outside-collaborators",
            "Outside collaborators read",
            accounts
                .outside_collaborators
                .as_ref()
                .map(|_| ())
                .map_err(|gap| *gap),
        ),
        (
            "invitations",
            "Pending invitations read",
            accounts
                .invitations
                .as_ref()
                .map(|_| ())
                .map_err(|gap| *gap),
        ),
    ];
    let failed_listings: Vec<(&str, &str, Gap)> = listing_specs
        .iter()
        .filter_map(|(key, label, source)| source.err().map(|gap| (*key, *label, gap)))
        .collect();

    let roster_ready = single_roster.filter(|recorded| {
        recorded.roster.complete
            && (!recorded.roster.people.is_empty() || !recorded.roster.conflicts.is_empty())
    });

    // If any GitHub listing failed, return insufficient evidence naming the exact gap(s)
    // (including missing-permission-members when Members read is not accepted).
    if !failed_listings.is_empty() {
        let mut gaps: Vec<Gap> = Vec::new();
        for (_, _, gap) in &failed_listings {
            if !gaps.contains(gap) {
                gaps.push(*gap);
            }
        }
        let mut facts = match (
            failed_listings.len() == listing_specs.len(),
            gaps.as_slice(),
        ) {
            (true, [gap]) => vec![fact(
                "accounts-listing".to_owned(),
                "Organization accounts",
                unread(gap),
            )],
            _ => failed_listings
                .iter()
                .map(|(key, label, gap)| fact(format!("{key}-listing"), label, unread(gap)))
                .collect(),
        };
        if let Some(recorded) = single_roster {
            facts.push(roster_fact(recorded));
        }
        if roster_ready.is_none() {
            facts.push(roster_gap_fact(roster));
        }
        let result = run::result(
            workspace,
            ACCOUNTS_LINKED_TO_PEOPLE,
            target.clone(),
            Evaluation {
                outcome: Outcome::InsufficientEvidence,
                gaps,
                facts,
                named: None,
            },
            started_at,
            finished_at,
        )
        .with_judged(serde_json::to_value(LinkedPeopleInputs::default()).unwrap_or_default())
        .with_settings(settings.clone());
        return ensure_fits(workspace, target, settings, started_at, finished_at, result);
    }

    let (Ok(raw_members), Ok(raw_collaborators), Ok(raw_invitations)) = (
        &accounts.members,
        &accounts.outside_collaborators,
        &accounts.invitations,
    ) else {
        unreachable!("failed_listings is empty");
    };

    let mut malformed = Vec::new();
    if raw_members
        .iter()
        .any(|account| !valid_account_record(account))
    {
        malformed.push(("members", "Members read"));
    }
    if raw_collaborators
        .iter()
        .any(|account| !valid_account_record(account))
    {
        malformed.push(("outside-collaborators", "Outside collaborators read"));
    }
    if raw_invitations
        .iter()
        .any(|invitation| !valid_invitation_record(invitation))
    {
        malformed.push(("invitations", "Pending invitations read"));
    }
    if !malformed.is_empty() {
        let gap = Gap::not_stated("a usable ID and login for every account");
        let mut facts: Vec<(String, String, String)> = malformed
            .into_iter()
            .map(|(key, label)| {
                fact(
                    format!("{key}-listing"),
                    label,
                    "GitHub returned a malformed account record (missing ID or invalid login/email), so accounts cannot be judged.".to_owned(),
                )
            })
            .collect();
        if let Some(recorded) = single_roster {
            facts.push(roster_fact(recorded));
        }
        if roster_ready.is_none() {
            facts.push(roster_gap_fact(roster));
        }
        let result = run::result(
            workspace,
            ACCOUNTS_LINKED_TO_PEOPLE,
            target.clone(),
            Evaluation {
                outcome: Outcome::InsufficientEvidence,
                gaps: vec![gap],
                facts,
                named: None,
            },
            started_at,
            finished_at,
        )
        .with_judged(serde_json::to_value(LinkedPeopleInputs::default()).unwrap_or_default())
        .with_settings(settings.clone());
        return ensure_fits(workspace, target, settings, started_at, finished_at, result);
    }

    let members = dedup_accounts(raw_members);
    let collaborators = dedup_accounts(raw_collaborators);
    let invitations = dedup_invitations(raw_invitations);

    // Every GitHub organization has at least one member; an empty list cannot decide anything.
    if members.is_empty() {
        let mut facts = vec![fact(
            "evidence-gap-members".to_owned(),
            "Evidence gap",
            "GitHub returned no organization members, so accounts cannot be judged. Check the GitHub App installation and Members (read) permission and run the check again.".to_owned(),
        )];
        if let Some(recorded) = single_roster {
            facts.push(roster_fact(recorded));
        }
        if roster_ready.is_none() {
            facts.push(roster_gap_fact(roster));
        }
        let result = run::result(
            workspace,
            ACCOUNTS_LINKED_TO_PEOPLE,
            target.clone(),
            Evaluation {
                outcome: Outcome::InsufficientEvidence,
                gaps: vec![Gap::not_stated("any organization member")],
                facts,
                named: None,
            },
            started_at,
            finished_at,
        )
        .with_judged(serde_json::to_value(LinkedPeopleInputs::default()).unwrap_or_default())
        .with_settings(settings.clone());
        return ensure_fits(workspace, target, settings, started_at, finished_at, result);
    }

    // Without a complete, non-empty people roster from a single active HR source, never pass.
    let Some(recorded) = roster_ready else {
        let mut facts = vec![roster_gap_fact(roster)];
        if let Some(recorded) = single_roster {
            facts.push(roster_fact(recorded));
        }
        let result = run::result(
            workspace,
            ACCOUNTS_LINKED_TO_PEOPLE,
            target.clone(),
            Evaluation {
                outcome: Outcome::InsufficientEvidence,
                gaps: vec![Gap::because(
                    crate::connector_contract::leavers::missing_roster_reason(roster),
                )],
                facts,
                named: None,
            },
            started_at,
            finished_at,
        )
        .with_judged(serde_json::to_value(LinkedPeopleInputs::default()).unwrap_or_default())
        .with_settings(settings.clone());
        return ensure_fits(workspace, target, settings, started_at, finished_at, result);
    };

    // Index the HR roster by normalized work email and track conflicting HR work emails so
    // accounts matched to conflicting HR records stay undecided rather than failing as unmatched.
    let mut roster_by_email: BTreeMap<String, Vec<&Person>> = BTreeMap::new();
    for person in &recorded.roster.people {
        if let Some(email) = person.key(MatchKey::WorkEmail) {
            roster_by_email.entry(email).or_default().push(person);
        }
    }
    let conflict_emails: BTreeSet<String> = recorded
        .roster
        .conflicts
        .iter()
        .map(|conflict| conflict.work_email.trim().to_ascii_lowercase())
        .filter(|email| !email.is_empty())
        .collect();
    let lookup_roster = |email_lower: &str| -> (RosterMatch, Option<&Person>, bool) {
        if conflict_emails.contains(email_lower) {
            return (RosterMatch::Ambiguous, None, true);
        }
        match roster_by_email
            .get(email_lower)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            [] => (RosterMatch::NotOnRoster, None, false),
            [person] => match person.status {
                Status::Active | Status::NotStarted => (RosterMatch::Current, Some(*person), false),
                Status::Leaver => (
                    RosterMatch::Leaver {
                        end_date: person.end_date,
                    },
                    Some(*person),
                    false,
                ),
                Status::Other => (RosterMatch::UnmappedStatus, Some(*person), false),
            },
            _ => (RosterMatch::Ambiguous, None, false),
        }
    };

    let parsed = ParsedSettings::from_settings(settings);
    let today = finished_at.date_naive();
    let hr_conflicts = recorded.roster.conflicts.len();

    let mut inputs = LinkedPeopleInputs {
        sources_complete: true,
        hr_roster_conflicts: hr_conflicts,
        ..LinkedPeopleInputs::default()
    };
    let mut linked_acc: BTreeMap<String, (String, RosterMatch, usize)> = BTreeMap::new();
    let mut dual_acc: BTreeMap<(String, String), (RosterMatch, usize)> = BTreeMap::new();
    let mut unlinked_set: BTreeSet<String> = BTreeSet::new();
    let mut conflicting_set: BTreeSet<String> = BTreeSet::new();
    let mut evaluated: Vec<EvaluatedAccount<'_, '_>> =
        Vec::with_capacity(members.len() + collaborators.len() + invitations.len());

    let login_only_accounts = members
        .iter()
        .map(|member| (MembershipKind::Member, member.id, member.login.as_str()))
        .chain(collaborators.iter().map(|collaborator| {
            (
                MembershipKind::OutsideCollaborator,
                collaborator.id,
                collaborator.login.as_str(),
            )
        }))
        .chain(invitations.iter().filter_map(|invitation| {
            match (invitation.login.as_deref(), invitation.email.as_deref()) {
                (Some(login), None) => Some((MembershipKind::Invitation, invitation.id, login)),
                _ => None,
            }
        }));

    for (kind, id, login) in login_only_accounts {
        let login_lower = login.trim().to_ascii_lowercase();
        let linked = parsed.links.as_ref().and_then(|map| map.get(&login_lower));
        let is_service = parsed
            .service_accounts
            .as_ref()
            .is_some_and(|set| set.contains(&login_lower));

        let (standing, linked_email, person) = match linked {
            Some(_) if is_service => {
                conflicting_set.insert(login_lower);
                (Standing::ConflictingSettings, None, None)
            }
            Some(emails) if emails.len() > 1 => {
                conflicting_set.insert(login_lower);
                (Standing::AmbiguousLink, None, None)
            }
            Some(emails) => {
                let email_lower = &emails[0];
                let (matched, person, conflicted) = lookup_roster(email_lower);
                let entry = linked_acc
                    .entry(login_lower)
                    .or_insert_with(|| (email_lower.clone(), matched, 0));
                entry.2 += 1;
                let standing = if conflicted {
                    Standing::ConflictingRoster
                } else {
                    roster_standing(matched, parsed.grace, today, true)
                };
                (standing, Some(email_lower.clone()), person)
            }
            None => {
                unlinked_set.insert(login_lower);
                if is_service {
                    (Standing::ApprovedServiceAccount, None, None)
                } else if parsed.links.is_none() || parsed.service_accounts.is_none() {
                    (
                        Standing::SettingsNotSet {
                            needs_links: parsed.links.is_none(),
                            needs_service_accounts: parsed.service_accounts.is_none(),
                        },
                        None,
                        None,
                    )
                } else {
                    (Standing::Unmatched, None, None)
                }
            }
        };

        evaluated.push(EvaluatedAccount {
            kind,
            id,
            login: Some(login),
            email: None,
            linked_email,
            person,
            standing,
        });
    }

    for invitation in &invitations {
        match (invitation.login.as_deref(), invitation.email.as_deref()) {
            (Some(_), None) => {}
            (None, Some(email)) => {
                let email_lower = email.trim().to_ascii_lowercase();
                let (matched, person, conflicted) = lookup_roster(&email_lower);
                match matched {
                    RosterMatch::Current => inputs.email_current += 1,
                    RosterMatch::NotOnRoster => inputs.email_unmatched += 1,
                    RosterMatch::Ambiguous
                    | RosterMatch::UnmappedStatus
                    | RosterMatch::Leaver { end_date: None } => {
                        inputs.email_undecided += 1;
                    }
                    RosterMatch::Leaver {
                        end_date: Some(end),
                    } => {
                        *inputs.email_leavers.entry(end).or_default() += 1;
                    }
                }
                let standing = if conflicted {
                    Standing::ConflictingRoster
                } else {
                    roster_standing(matched, parsed.grace, today, false)
                };
                evaluated.push(EvaluatedAccount {
                    kind: MembershipKind::Invitation,
                    id: invitation.id,
                    login: None,
                    email: Some(email),
                    linked_email: None,
                    person,
                    standing,
                });
            }
            (Some(login), Some(email)) => {
                let login_lower = login.trim().to_ascii_lowercase();
                let email_lower = email.trim().to_ascii_lowercase();
                let (matched, person, conflicted) = lookup_roster(&email_lower);
                let entry = dual_acc
                    .entry((login_lower.clone(), email_lower.clone()))
                    .or_insert((matched, 0));
                entry.1 += 1;

                let linked = parsed.links.as_ref().and_then(|map| map.get(&login_lower));
                let is_service = parsed
                    .service_accounts
                    .as_ref()
                    .is_some_and(|set| set.contains(&login_lower));

                let (standing, linked_email, matched_person) = if linked.is_some() && is_service {
                    (Standing::ConflictingSettings, None, None)
                } else if linked.is_some_and(|emails| emails.len() > 1) {
                    (Standing::AmbiguousLink, None, None)
                } else if linked.is_some_and(|emails| emails[0] != email_lower)
                    || (is_service && matched != RosterMatch::NotOnRoster)
                {
                    (Standing::ConflictingIdentity, None, None)
                } else if is_service {
                    (Standing::ApprovedServiceAccount, None, None)
                } else if matched != RosterMatch::NotOnRoster {
                    let standing = if conflicted {
                        Standing::ConflictingRoster
                    } else {
                        roster_standing(matched, parsed.grace, today, false)
                    };
                    (standing, None, person)
                } else if linked.is_some() {
                    (Standing::LinkedEmailNotOnRoster, Some(email_lower), None)
                } else if parsed.service_accounts.is_none() {
                    (
                        Standing::SettingsNotSet {
                            needs_links: false,
                            needs_service_accounts: true,
                        },
                        None,
                        None,
                    )
                } else {
                    (Standing::Unmatched, None, None)
                };

                evaluated.push(EvaluatedAccount {
                    kind: MembershipKind::Invitation,
                    id: invitation.id,
                    login: Some(login),
                    email: Some(email),
                    linked_email,
                    person: matched_person,
                    standing,
                });
            }
            (None, None) => {
                // `parse_invitation` guarantees at least one of login/email; treat defensively.
                inputs.email_undecided += 1;
                evaluated.push(EvaluatedAccount {
                    kind: MembershipKind::Invitation,
                    id: invitation.id,
                    login: None,
                    email: None,
                    linked_email: None,
                    person: None,
                    standing: Standing::AmbiguousRoster,
                });
            }
        }
    }

    inputs.linked_logins = linked_acc
        .into_iter()
        .map(|(login, (email, roster, count))| LinkedLogin {
            login,
            email,
            roster,
            count,
        })
        .collect();
    inputs.dual_invitations = dual_acc
        .into_iter()
        .map(|((login, email), (roster, count))| DualInvitation {
            login,
            email,
            roster,
            count,
        })
        .collect();
    inputs.unlinked_logins = unlinked_set.into_iter().collect();
    inputs.conflicting_logins = conflicting_set.into_iter().collect();

    // Sort observations so failures come first, then undecided, then passing.
    evaluated.sort_by_key(|a| (a.standing.rank(), a.kind, a.id));

    let count = |pred: fn(Standing) -> bool| {
        evaluated
            .iter()
            .filter(|account| pred(account.standing))
            .count()
    };
    let failing_count = count(Standing::failed);
    let undecided_count = count(Standing::undecided);
    // A known failure can coexist with accounts we could not judge. Accepting the
    // known accounts must never hide that uncertainty.
    let failing = (undecided_count == 0 && hr_conflicts == 0 && failing_count > 0).then(|| {
        evaluated
            .iter()
            .filter(|account| account.standing.failed())
            .map(|account| {
                let id = account.id;
                match account.kind {
                    MembershipKind::Invitation => FailingResource::new(
                        format!("github-invitation/{id}"),
                        format!("Invitation #{id}"),
                    ),
                    MembershipKind::Member | MembershipKind::OutsideCollaborator => {
                        FailingResource::new(
                            format!("github-account/{id}"),
                            account.login.unwrap_or_default(),
                        )
                    }
                }
            })
            .collect::<Vec<_>>()
    });
    let current_count = evaluated
        .iter()
        .filter(|account| account.standing == Standing::CurrentPerson)
        .count();
    let service_count = evaluated
        .iter()
        .filter(|account| account.standing == Standing::ApprovedServiceAccount)
        .count();
    let within_grace_count = evaluated
        .iter()
        .filter(|account| account.standing == Standing::LeaverWithinGrace)
        .count();

    let waiting_links = evaluated
        .iter()
        .filter(|account| {
            matches!(
                account.standing,
                Standing::SettingsNotSet {
                    needs_links: true,
                    ..
                }
            )
        })
        .count();
    let waiting_service = evaluated
        .iter()
        .filter(|account| {
            matches!(
                account.standing,
                Standing::SettingsNotSet {
                    needs_service_accounts: true,
                    ..
                }
            )
        })
        .count();
    let waiting_grace = evaluated
        .iter()
        .filter(|account| account.standing == Standing::GraceNotSet)
        .count();

    let mut blocking_keys: Vec<&'static str> = Vec::new();
    let mut waiting = Vec::new();
    if waiting_links > 0 {
        blocking_keys.push(ACCOUNT_LINKS.key);
        waiting.push(format!(
            "{} is not set, and {waiting_links} {} cannot be matched to the people roster without it.",
            ACCOUNT_LINKS.label,
            if waiting_links == 1 {
                "account"
            } else {
                "accounts"
            },
        ));
    }
    if waiting_service > 0 {
        blocking_keys.push(APPROVED_SERVICE_ACCOUNTS.key);
        waiting.push(format!(
            "{} is not set, and {waiting_service} {} could be an approved service account.",
            APPROVED_SERVICE_ACCOUNTS.label,
            if waiting_service == 1 {
                "account"
            } else {
                "accounts"
            },
        ));
    }
    if waiting_grace > 0 {
        blocking_keys.push(LEAVER_GRACE_DAYS.key);
        waiting.push(format!(
            "{} is not set, and {waiting_grace} {} matched to a leaver past their end date cannot be judged without it.",
            LEAVER_GRACE_DAYS.label,
            if waiting_grace == 1 {
                "account"
            } else {
                "accounts"
            },
        ));
    }

    let decided = decide_inputs(&inputs, settings, today).unwrap_or(Outcome::InsufficientEvidence);
    let source = recorded.source_label();

    let accounts_summary_detail = if hr_conflicts == 0 {
        format!(
            "{} accounts read ({} members, {} outside collaborators, {} pending invitations). Current people: {current_count}. Approved service accounts: {service_count}. Leavers within grace: {within_grace_count}. Failing: {failing_count}. Undecided: {undecided_count}.",
            evaluated.len(),
            members.len(),
            collaborators.len(),
            invitations.len(),
        )
    } else {
        format!(
            "{} accounts read ({} members, {} outside collaborators, {} pending invitations). Current people: {current_count}. Approved service accounts: {service_count}. Leavers within grace: {within_grace_count}. Failing: {failing_count}. Undecided: {undecided_count}. Conflicting HR records: {hr_conflicts}.",
            evaluated.len(),
            members.len(),
            collaborators.len(),
            invitations.len(),
        )
    };
    let summary_facts = vec![
        roster_fact(recorded),
        fact(
            "accounts-summary".to_owned(),
            "Organization accounts",
            accounts_summary_detail,
        ),
    ];
    let account_facts: Vec<(String, String, String)> = evaluated
        .iter()
        .map(|account| account.observation(&source, recorded.provider, parsed.grace, today))
        .collect();
    let conflict_facts =
        crate::hr_roster::conflict_observations(&recorded.roster.conflicts, finished_at);
    let evaluated_keys: Vec<AccountKey> = evaluated
        .iter()
        .map(|account| match (account.login, account.email) {
            (Some(login), None) => AccountKey::LoginOnly(login.trim().to_ascii_lowercase()),
            (Some(login), Some(email)) => AccountKey::Dual(
                login.trim().to_ascii_lowercase(),
                email.trim().to_ascii_lowercase(),
            ),
            _ => AccountKey::EmailOnly,
        })
        .collect();
    let settings_digest = links_and_services_digest(&parsed);

    let inputs_for = |kept: usize| -> LinkedPeopleInputs {
        if kept >= evaluated_keys.len() {
            return inputs.clone();
        }
        let mut kept_login_only: BTreeSet<&str> = BTreeSet::new();
        let mut kept_dual: BTreeSet<(&str, &str)> = BTreeSet::new();
        for key in &evaluated_keys[..kept] {
            match key {
                AccountKey::LoginOnly(login) => {
                    kept_login_only.insert(login.as_str());
                }
                AccountKey::Dual(login, email) => {
                    kept_dual.insert((login.as_str(), email.as_str()));
                }
                AccountKey::EmailOnly => {}
            }
        }

        let mut linked_logins = Vec::new();
        let mut omitted_linked = OmittedLinked::default();
        for entry in &inputs.linked_logins {
            if kept_login_only.contains(entry.login.as_str()) {
                linked_logins.push(entry.clone());
            } else {
                omitted_linked.logins = omitted_linked.logins.saturating_add(1);
                match entry.roster {
                    RosterMatch::Current => {
                        omitted_linked.current = omitted_linked.current.saturating_add(entry.count);
                    }
                    RosterMatch::NotOnRoster => {
                        omitted_linked.not_on_roster =
                            omitted_linked.not_on_roster.saturating_add(entry.count);
                    }
                    RosterMatch::Leaver {
                        end_date: Some(end),
                    } => {
                        let slot = omitted_linked.leavers.entry(end).or_default();
                        *slot = slot.saturating_add(entry.count);
                    }
                    RosterMatch::Ambiguous
                    | RosterMatch::UnmappedStatus
                    | RosterMatch::Leaver { end_date: None } => {
                        omitted_linked.undecided =
                            omitted_linked.undecided.saturating_add(entry.count);
                    }
                }
            }
        }

        let mut dual_invitations = Vec::new();
        let mut omitted_dual = OmittedDualInvitations::default();
        for entry in &inputs.dual_invitations {
            if kept_dual.contains(&(entry.login.as_str(), entry.email.as_str())) {
                dual_invitations.push(entry.clone());
            } else {
                let linked = parsed.links.as_ref().and_then(|map| map.get(&entry.login));
                let is_service = parsed
                    .service_accounts
                    .as_ref()
                    .is_some_and(|set| set.contains(&entry.login));
                let conflict = (linked.is_some() && is_service)
                    || linked.is_some_and(|emails| emails.len() > 1 || emails[0] != entry.email)
                    || (is_service && entry.roster != RosterMatch::NotOnRoster);
                if conflict {
                    omitted_dual.undecided = omitted_dual.undecided.saturating_add(entry.count);
                } else if is_service {
                    omitted_dual.service_account =
                        omitted_dual.service_account.saturating_add(entry.count);
                } else {
                    match entry.roster {
                        RosterMatch::Current => {
                            omitted_dual.current = omitted_dual.current.saturating_add(entry.count);
                        }
                        RosterMatch::Leaver {
                            end_date: Some(end),
                        } => {
                            let slot = omitted_dual.leavers.entry(end).or_default();
                            *slot = slot.saturating_add(entry.count);
                        }
                        RosterMatch::Ambiguous
                        | RosterMatch::UnmappedStatus
                        | RosterMatch::Leaver { end_date: None } => {
                            omitted_dual.undecided =
                                omitted_dual.undecided.saturating_add(entry.count);
                        }
                        RosterMatch::NotOnRoster => {
                            if linked.is_none() && parsed.service_accounts.is_none() {
                                omitted_dual.waiting_service_accounts = omitted_dual
                                    .waiting_service_accounts
                                    .saturating_add(entry.count);
                            } else {
                                omitted_dual.unmatched =
                                    omitted_dual.unmatched.saturating_add(entry.count);
                            }
                        }
                    }
                }
            }
        }

        let mut unlinked_logins = Vec::new();
        let mut omitted_service_accounts = 0usize;
        let mut omitted_unlinked_unmatched = 0usize;
        let mut omitted_unlinked_waiting = 0usize;
        for login in &inputs.unlinked_logins {
            if kept_login_only.contains(login.as_str()) {
                unlinked_logins.push(login.clone());
            } else if parsed
                .service_accounts
                .as_ref()
                .is_some_and(|set| set.contains(login))
            {
                omitted_service_accounts = omitted_service_accounts.saturating_add(1);
            } else if parsed.links.is_none() || parsed.service_accounts.is_none() {
                omitted_unlinked_waiting = omitted_unlinked_waiting.saturating_add(1);
            } else {
                omitted_unlinked_unmatched = omitted_unlinked_unmatched.saturating_add(1);
            }
        }

        let mut conflicting_logins = Vec::new();
        let mut omitted_conflicting = 0usize;
        for login in &inputs.conflicting_logins {
            if kept_login_only.contains(login.as_str()) {
                conflicting_logins.push(login.clone());
            } else {
                omitted_conflicting = omitted_conflicting.saturating_add(1);
            }
        }

        let mut trimmed = LinkedPeopleInputs {
            sources_complete: true,
            email_current: inputs.email_current,
            email_unmatched: inputs.email_unmatched,
            email_leavers: inputs.email_leavers.clone(),
            email_undecided: inputs.email_undecided,
            linked_logins,
            dual_invitations,
            unlinked_logins,
            conflicting_logins,
            omitted_linked: (!omitted_linked.is_empty()).then_some(omitted_linked),
            omitted_dual_invitations: (!omitted_dual.is_empty()).then_some(omitted_dual),
            omitted_service_accounts,
            omitted_unlinked_unmatched,
            omitted_unlinked_waiting,
            omitted_conflicting,
            omitted_settings_digest: None,
            hr_roster_conflicts: inputs.hr_roster_conflicts,
        };
        if trimmed.has_omitted() {
            trimmed.omitted_settings_digest = Some(settings_digest.clone());
        }
        trimmed
    };

    let listable_total = account_facts.len() + conflict_facts.len();
    let keeping = |kept: usize| {
        let kept_failing = kept.min(failing_count);
        let kept_conflicts = (kept - kept_failing).min(conflict_facts.len());
        let kept_rest = kept - kept_failing - kept_conflicts;
        let kept_accounts = kept_failing + kept_rest;

        let mut facts = summary_facts.clone();
        facts.extend(account_facts[..kept_accounts].iter().cloned());
        if kept_accounts < account_facts.len() {
            let omitted = account_facts.len() - kept_accounts;
            let (noun, verb) = if omitted == 1 {
                ("account", "is")
            } else {
                ("accounts", "are")
            };
            facts.push(fact(
                "accounts-not-listed".to_owned(),
                "Not listed",
                format!(
                    "{omitted} more organization {noun} {verb} counted in the summary and not listed here, so that the record fits in one export.",
                ),
            ));
        }
        let mut result = run::result(
            workspace,
            ACCOUNTS_LINKED_TO_PEOPLE,
            target.clone(),
            Evaluation {
                outcome: decided,
                gaps: Vec::new(),
                facts,
                named: None,
            },
            started_at,
            finished_at,
        );
        if !conflict_facts.is_empty() {
            let mut extra: Vec<Observation> = conflict_facts[..kept_conflicts].to_vec();
            if kept_conflicts < conflict_facts.len() {
                extra.push(shared_leavers::unlisted_conflicts_fact(
                    conflict_facts.len() - kept_conflicts,
                    finished_at,
                ));
            }
            result = result.with_observations(extra);
        }
        if decided == Outcome::InsufficientEvidence && !waiting.is_empty() {
            result = result.undecided_for(
                blocking_keys.iter().copied(),
                vec![Observation {
                    key: "setting-missing".to_owned(),
                    label: "Setting not set".to_owned(),
                    detail: format!(
                        "The verdict depends on it: {} Set the needed settings on this test's page, or confirm none.",
                        waiting.join(" "),
                    ),
                    source: "Open Compliance test settings".to_owned(),
                    observed_at: finished_at,
                }],
            );
        }
        let judged = serde_json::to_value(inputs_for(kept_accounts)).unwrap_or_default();
        result.with_judged(judged).with_settings(settings.clone())
    };

    let with_resources = |result: CheckResult| {
        portable::without_unfit_resources(workspace, result.with_failing_resources(failing))
    };
    let whole = keeping(listable_total);
    if portable::fits(workspace, &whole) {
        return with_resources(whole);
    }
    let smallest = keeping(0);
    if !portable::fits(workspace, &smallest) {
        return export_too_large(workspace, target, settings, started_at, finished_at);
    }
    let (mut fitting, mut over) = (0usize, listable_total);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    with_resources(if fitting == 0 {
        smallest
    } else {
        keeping(fitting)
    })
}
