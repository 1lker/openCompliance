//! An identity provider as the workspace's one source of people (#2007), for a company with no HR
//! system, or with one it does not want to use here.
//!
//! A workspace takes its people from its connected HR systems until an operator chooses Google
//! Workspace, Okta or Microsoft Entra ID instead. From then on [`crate::hr_roster::latest`] returns
//! the chosen directory's people and nothing an HR system recorded, so there is one source at any
//! time and every people test reads it without knowing which one it is.
//!
//! An account is weaker evidence than an HR record. A directory also holds accounts that are no
//! person, which [`left_out_reason`] leaves out until an operator says otherwise, and a suspended
//! or deleted account may belong to someone on leave. Such a person is neither active nor a leaver
//! until an operator decides: [`roster`] reports them as [`ConflictKind::UnconfirmedLeaver`], so a
//! test that would need the answer records insufficient evidence. An account with the address of
//! someone who left before may be theirs or a newcomer's, and waits for an answer the same way
//! ([`ConflictKind::UnconfirmedHolder`]).

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::{
    limits,
    people::{PersonRef, person_sql},
    validation,
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    connector_contract::{Provider, schedule::FIRST_INTERVAL_HOURS},
    hr_roster::{ConflictKind, Person, PersonConflict, PersonSource, Roster, Status},
};

/// The identity providers that can be the source of people.
pub const PROVIDERS: [Provider; 3] = [Provider::GoogleWorkspace, Provider::Okta, Provider::Entra];

/// The longest account ID kept, which every supported provider's IDs are well under.
const ACCOUNT_ID_MAX: usize = 200;

/// The hours until a directory that could not be read is tried again: until then every people test
/// has no people list to judge by.
pub const RETRY_HOURS: i32 = 1;

/// Whether `provider` can be the source of people.
pub fn is_provider(provider: Provider) -> bool {
    PROVIDERS.contains(&provider)
}

/// Whether an account can be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = PeopleSourceAccountState)]
pub enum AccountState {
    Active,
    /// Created and not yet activated.
    NotStarted,
    /// Suspended, archived, deactivated or disabled.
    Suspended,
    /// Held at an earlier read and no longer listed.
    Deleted,
}

/// One account as a directory reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryAccount {
    pub id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub department: Option<String>,
    pub title: Option<String>,
    pub state: AccountState,
    /// The state as the provider names it.
    pub source_status: String,
    /// The provider marks the account as a guest from another organisation.
    pub guest: bool,
    pub start_date: Option<NaiveDate>,
    pub created_on: Option<NaiveDate>,
    /// The day the account took this state, when the provider says so.
    pub state_since: Option<NaiveDate>,
}

/// Why a directory could not be read in full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = PeopleSourceFailure)]
pub enum ReadFailure {
    /// The provider refused the credential or the permission to list users.
    Refused,
    RateLimited,
    /// The provider could not be reached, or its answer was not a complete list.
    Unavailable,
    /// The provider is not connected to this workspace.
    NotConnected,
}

/// What an operator decided about an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = PeopleSourceDecision)]
pub enum Decision {
    /// The account belongs to someone who works here. For a suspended or deleted account it holds
    /// only while the account stays in the state it was decided in.
    Here,
    /// The person has left.
    Left,
    /// The account is not a person of the company, such as a shared mailbox.
    LeftOut,
}

/// Why an account is left out of the people list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PeopleSourceLeftOutReason)]
pub enum LeftOutReason {
    /// The provider marks the account as a guest from another organisation.
    Guest,
    /// The address names a role or a system, such as `support@` or `svc-backup@`.
    SharedAddress,
    /// An operator left it out.
    ByHand,
}

/// Where an account stands in the people list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PeopleSourceStanding)]
pub enum Standing {
    /// In the list as someone who works here.
    Person,
    /// Suspended or deleted, and nobody has said whether the person left; in use although the
    /// person is recorded as having left; or with the address of someone who left before, and
    /// nobody has said whether it is the same person.
    ToConfirm,
    /// An operator confirmed that the person left.
    Left,
    /// Not in the list.
    LeftOut,
}

/// The mailbox names RFC 2142 reserves for roles and services, and the common ones beside them.
/// An address whose whole local part is one of these is a role, not a person.
const ROLE_NAMES: &[&str] = &[
    // RFC 2142
    "abuse",
    "ftp",
    "hostmaster",
    "info",
    "marketing",
    "news",
    "noc",
    "postmaster",
    "sales",
    "security",
    "support",
    "usenet",
    "uucp",
    "webmaster",
    "www",
    // Common beside them
    "accounting",
    "accounts",
    "admin",
    "administrator",
    "billing",
    "careers",
    "contact",
    "do-not-reply",
    "donotreply",
    "finance",
    "hello",
    "help",
    "helpdesk",
    "hr",
    "invoices",
    "it",
    "jobs",
    "legal",
    "no-reply",
    "noreply",
    "notifications",
    "office",
    "ops",
    "payroll",
    "people",
    "press",
    "privacy",
    "root",
    "service",
    "team",
];

/// How the name of an account made for a system starts.
const SYSTEM_PREFIXES: &[&str] = &["svc-", "svc_", "svc.", "service-", "service_"];

/// Why an account nobody decided on is left out: only what the provider or the address itself
/// says, so a person is never left out on a guess about their name.
fn left_out_reason(guest: bool, email: Option<&str>) -> Option<LeftOutReason> {
    if guest {
        return Some(LeftOutReason::Guest);
    }
    let local = email?.split('@').next()?.trim().to_ascii_lowercase();
    (ROLE_NAMES.contains(&local.as_str())
        || SYSTEM_PREFIXES
            .iter()
            .any(|prefix| local.starts_with(prefix)))
    .then_some(LeftOutReason::SharedAddress)
}

/// One stored account with the newest decision about it.
#[derive(Clone, Debug, FromRow)]
pub struct Account {
    pub account_id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub department: Option<String>,
    pub title: Option<String>,
    pub state: AccountState,
    pub source_status: String,
    pub guest: bool,
    pub start_date: Option<NaiveDate>,
    pub created_on: Option<NaiveDate>,
    pub state_since: Option<NaiveDate>,
    pub decision: Option<Decision>,
    pub left_on: Option<NaiveDate>,
    pub decided_state: Option<AccountState>,
    pub decided_at: Option<DateTime<Utc>>,
    /// Who decided, as [`open_compliance_core::people::PersonRef`].
    #[sqlx(json(nullable))]
    pub decided_by: Option<PersonRef>,
    /// Someone the people directory records as having left, by this account or its address, while
    /// nobody who works here is recorded under either.
    #[sqlx(json(nullable))]
    pub leaver: Option<RecordedLeaver>,
}

/// A person the people directory records as having left.
#[derive(Clone, Debug, Deserialize)]
pub struct RecordedLeaver {
    pub name: String,
    pub left_on: NaiveDate,
    left_at: Option<DateTime<Utc>>,
    /// The account of this source the person is recorded under, if any.
    pub account_id: Option<String>,
    /// The person was recorded under another account of this source, or left before this account
    /// was created, so the account may be that of someone who was given the address since.
    maybe_someone_else: bool,
}

impl AccountState {
    /// Suspended or deleted, so nobody can use the account.
    pub fn gone(self) -> bool {
        matches!(self, Self::Suspended | Self::Deleted)
    }
}

impl Account {
    /// The day the people directory recorded that this account's person left, when nobody has
    /// answered for the account since.
    pub fn recorded_left_on(&self) -> Option<NaiveDate> {
        let leaver = self
            .leaver
            .as_ref()
            .filter(|leaver| !leaver.maybe_someone_else)?;
        let unanswered = match self.decision {
            None => true,
            Some(Decision::Here) => self.decided_at < leaver.left_at,
            Some(Decision::Left | Decision::LeftOut) => false,
        };
        unanswered.then_some(leaver.left_on)
    }

    /// Someone who left and had this account's address, and is not recorded under the account
    /// itself. Whether the account is theirs is for an operator to say.
    pub fn address_leaver(&self) -> Option<&RecordedLeaver> {
        self.leaver
            .as_ref()
            .filter(|leaver| leaver.account_id.as_ref() != Some(&self.account_id))
    }

    /// The address was that of someone who left, and nobody has said whether this account is
    /// theirs or a newcomer's.
    fn holder_unknown(&self) -> bool {
        self.decision.is_none()
            && self
                .leaver
                .as_ref()
                .is_some_and(|leaver| leaver.maybe_someone_else)
    }

    /// The day the account's person left, as an operator or the people directory recorded it.
    pub fn person_left_on(&self) -> Option<NaiveDate> {
        self.left_on.or_else(|| self.recorded_left_on())
    }

    /// The person left, by an operator's answer or the people directory's record. They stay a
    /// leaver while an account that can be used waits for a new answer.
    fn person_left(&self) -> bool {
        self.decision == Some(Decision::Left) || self.recorded_left_on().is_some()
    }

    /// Where the account stands, and why when it is left out.
    pub fn standing(&self) -> (Standing, Option<LeftOutReason>) {
        match self.decision {
            // Confirmed for a closed account that can be used again since.
            Some(Decision::Left)
                if !self.state.gone() && self.decided_state.is_some_and(AccountState::gone) =>
            {
                return (Standing::ToConfirm, None);
            }
            Some(Decision::Left) => return (Standing::Left, None),
            Some(Decision::LeftOut) => return (Standing::LeftOut, Some(LeftOutReason::ByHand)),
            _ if self.recorded_left_on().is_some() => {
                return if self.state.gone() {
                    (Standing::Left, None)
                } else {
                    (Standing::ToConfirm, None)
                };
            }
            Some(Decision::Here)
                if !self.state.gone() || self.decided_state == Some(self.state) =>
            {
                return (Standing::Person, None);
            }
            // Someone said the person works here, so the address no longer leaves them out, and
            // the account changed since, so they are asked again.
            Some(Decision::Here) => return (Standing::ToConfirm, None),
            None => {}
        }
        if let Some(reason) = left_out_reason(self.guest, self.email.as_deref()) {
            return (Standing::LeftOut, Some(reason));
        }
        if self.state.gone() || self.holder_unknown() {
            (Standing::ToConfirm, None)
        } else {
            (Standing::Person, None)
        }
    }

    fn person(&self, status: Status) -> Person {
        Person {
            id: self.account_id.clone(),
            status,
            source_status: self.source_status.clone(),
            start_date: self.start_date,
            end_date: (status == Status::Leaver)
                .then(|| self.person_left_on())
                .flatten(),
            work_email: self.email.clone(),
            manager_id: None,
            department: self.department.clone(),
            title: self.title.clone(),
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        }
    }
}

/// The account in use that has the address of `account`, which is suspended or deleted: the same
/// person's newer account, or that of someone who was given the address since.
pub fn successor<'a>(accounts: &'a [Account], account: &Account) -> Option<&'a Account> {
    let address = account.email.as_deref()?.to_lowercase();
    if !account.state.gone() {
        return None;
    }
    accounts.iter().find(|other| {
        other.account_id != account.account_id
            && !other.state.gone()
            && (other.standing().0 == Standing::Person
                // Waits for an answer about this account's own person.
                || (other.holder_unknown()
                    && other
                        .leaver
                        .as_ref()
                        .is_some_and(|leaver| leaver.account_id.as_ref() == Some(&account.account_id))))
            && other
                .email
                .as_deref()
                .is_some_and(|email| email.to_lowercase() == address)
    })
}

/// The workspace's chosen identity provider and how its last read went.
#[derive(Clone, Debug, FromRow)]
pub struct Source {
    #[sqlx(try_from = "String")]
    provider: SourceProvider,
    pub chosen_by_member_id: String,
    pub chosen_at: DateTime<Utc>,
    pub read_at: Option<DateTime<Utc>>,
    pub attempted_at: Option<DateTime<Utc>>,
    pub failure: Option<ReadFailure>,
    pub next_read_at: DateTime<Utc>,
    /// The provider is still connected through the connection the last complete read used.
    pub connected: bool,
}

#[derive(Clone, Copy, Debug)]
struct SourceProvider(Provider);

impl TryFrom<String> for SourceProvider {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Provider::parse(&value)
            .filter(|provider| is_provider(*provider))
            .map(Self)
            .ok_or_else(|| format!("unknown source of people {value}"))
    }
}

impl Source {
    pub fn provider(&self) -> Provider {
        self.provider.0
    }

    /// Whether the stored accounts are the directory's present ones.
    pub fn current(&self) -> bool {
        self.connected && self.read_at.is_some() && self.failure.is_none()
    }
}

/// The identity provider the workspace takes its people from; `None` while its HR systems are the
/// source.
pub async fn chosen(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Source>, sqlx::Error> {
    sqlx::query_as::<_, Source>(
        "SELECT source.provider, source.chosen_by_member_id, source.chosen_at, source.read_at,
                source.attempted_at, source.failure, source.next_read_at,
                inventory.disconnected_at IS NULL
                    AND (source.read_at IS NULL
                         OR source.connection_generation
                            = COALESCE(inventory.connection_generation, 0)) AS connected
         FROM people_sources source
         LEFT JOIN connector_inventory inventory
           ON (inventory.workspace_id, inventory.provider)
              = (source.workspace_id, source.provider)
         WHERE source.workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Whether another account that can be used has the address of `account`, so a person known by the
/// address alone is not taken for this account's.
pub fn address_held_elsewhere<'a>(
    mut accounts: impl Iterator<Item = &'a Account>,
    account: &Account,
) -> bool {
    let Some(address) = account.email.as_deref().map(str::to_lowercase) else {
        return false;
    };
    accounts.any(|other| {
        other.account_id != account.account_id
            && !other.state.gone()
            && !matches!(other.standing().0, Standing::Left | Standing::LeftOut)
            && other
                .email
                .as_deref()
                .is_some_and(|email| email.to_lowercase() == address)
    })
}

/// Every stored account of the workspace's source, by ID, with the newest decision about each and
/// the leaver the people directory records under the account or its address.
pub async fn accounts(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<Vec<Account>, sqlx::Error> {
    sqlx::query_as::<_, Account>(concat!(
        "SELECT account.account_id, account.email, account.display_name, account.department,
                account.title, account.state, account.source_status, account.guest,
                account.start_date, account.created_on, account.state_since,
                decided.decision, decided.left_on, decided.account_state AS decided_state,
                decided.decided_at, recorded.leaver,
                ",
        person_sql!("account.workspace_id", "decided.decided_by_member_id"),
        " AS decided_by
         FROM people_source_accounts account
         LEFT JOIN LATERAL (
             SELECT decision, left_on, account_state, decided_at, decided_by_member_id
             FROM people_source_decisions decision
             WHERE (decision.workspace_id, decision.provider, decision.account_id)
                   = (account.workspace_id, account.provider, account.account_id)
             ORDER BY decision.id DESC LIMIT 1
         ) decided ON true
         LEFT JOIN LATERAL (
             SELECT jsonb_build_object(
                        'name', person.display_name,
                        'left_on', person.left_on,
                        'left_at', person.left_at,
                        'account_id', CASE WHEN reference.of_source
                            THEN substr(person.external_ref, length(account.provider) + 2) END,
                        'maybe_someone_else', NOT reference.own
                            AND (reference.of_source
                                 OR COALESCE(account.created_on > person.left_on, false))
                    ) AS leaver
             FROM policy_directory_people person
             CROSS JOIN LATERAL (
                 SELECT COALESCE(person.external_ref = account.provider || ':' || account.account_id,
                                 false) AS own,
                        COALESCE(starts_with(person.external_ref, account.provider || ':'),
                                 false) AS of_source
             ) reference
             WHERE person.workspace_id = account.workspace_id AND NOT person.active
               AND person.left_on IS NOT NULL
               AND (reference.own OR lower(person.email) = lower(account.email))
               AND NOT EXISTS (
                   SELECT 1 FROM policy_directory_people present
                   WHERE present.workspace_id = account.workspace_id AND present.active
                     AND (present.external_ref = account.provider || ':' || account.account_id
                          OR (lower(present.email) = lower(account.email)
                              -- Whoever has the address now under another account is not the
                              -- person recorded under this one.
                              AND NOT (reference.own AND COALESCE(
                                  starts_with(present.external_ref, account.provider || ':'),
                                  false)))))
             ORDER BY reference.own DESC, person.left_on DESC, person.id DESC LIMIT 1
         ) recorded ON true
         WHERE account.workspace_id = $1 AND account.provider = $2
         ORDER BY account.account_id"
    ))
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_all(connection)
    .await
}

/// Records what an operator decided about `account`, in the state it is in now.
pub async fn decide(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    account: &Account,
    decision: Decision,
    left_on: Option<NaiveDate>,
    member: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO people_source_decisions
             (workspace_id, provider, account_id, decision, left_on, account_state,
              decided_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(&account.account_id)
    .bind(decision)
    .bind(left_on)
    .bind(account.state)
    .bind(member)
    .execute(connection)
    .await?;
    Ok(())
}

/// The people list the stored accounts give, in the shape every people test reads. It is complete
/// only when the directory's latest read was: otherwise it lists nobody and decides nothing.
pub fn roster(source: &Source, accounts: &[Account]) -> Roster {
    let as_of = source
        .read_at
        .or(source.attempted_at)
        .unwrap_or(source.chosen_at);
    let mut roster = Roster {
        as_of,
        complete: source.current(),
        people: Vec::new(),
        sources: Vec::new(),
        conflicts: Vec::new(),
    };
    if !roster.complete {
        return roster;
    }
    for account in accounts {
        match account.standing().0 {
            Standing::ToConfirm if account.person_left() => {
                roster.people.push(account.person(Status::Leaver));
            }
            Standing::Person => roster.people.push(account.person(
                if account.state == AccountState::NotStarted {
                    Status::NotStarted
                } else {
                    Status::Active
                },
            )),
            Standing::Left => roster.people.push(account.person(Status::Leaver)),
            Standing::ToConfirm => roster.conflicts.push(PersonConflict {
                work_email: account
                    .email
                    .clone()
                    .unwrap_or_else(|| account.account_id.clone()),
                kind: if account.holder_unknown() {
                    ConflictKind::UnconfirmedHolder
                } else {
                    ConflictKind::UnconfirmedLeaver
                },
                records: vec![PersonSource::from_person(
                    source.provider(),
                    &account.person(Status::Other),
                )],
            }),
            Standing::LeftOut => {}
        }
    }
    roster
}

/// What a read needs to know before it calls the provider, and what [`store`] checks before it
/// keeps the answer.
#[derive(Clone, Debug)]
pub struct Read {
    pub workspace: String,
    pub provider: Provider,
    chosen_at: DateTime<Utc>,
    began_at: DateTime<Utc>,
    generation: i64,
}

/// Starts a read of the workspace's source: the source and the connection as they stand now.
/// `None` when the workspace has no identity provider as its source.
pub async fn begin(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Read>, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, DateTime<Utc>, DateTime<Utc>, i64)>(
        "SELECT source.provider, source.chosen_at, clock_timestamp(),
                COALESCE(inventory.connection_generation, 0)
         FROM people_sources source
         LEFT JOIN connector_inventory inventory
           ON (inventory.workspace_id, inventory.provider)
              = (source.workspace_id, source.provider)
         WHERE source.workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    Ok(row.and_then(|(provider, chosen_at, began_at, generation)| {
        Some(Read {
            workspace: workspace.to_owned(),
            provider: Provider::parse(&provider)?,
            chosen_at,
            began_at,
            generation,
        })
    }))
}

fn text(value: Option<&str>, max: usize) -> Option<String> {
    let value: String = value?.trim().chars().take(max).collect();
    validation::single_line_text(&value, max)
}

/// Keeps what a read returned, in the caller's transaction. A complete list replaces the stored
/// accounts; an account it no longer holds is kept as deleted, so its person can be asked about.
/// A failed read keeps the accounts and records why, and the people list is incomplete until the
/// next complete read. Returns false, and keeps nothing, when the source was changed, the provider
/// disconnected or a read that began later was kept while this one ran.
pub async fn store(
    connection: &mut PgConnection,
    read: &Read,
    result: &Result<Vec<DirectoryAccount>, ReadFailure>,
) -> Result<bool, sqlx::Error> {
    crate::connector_inventory::lock_provider(&mut *connection, &read.workspace, read.provider)
        .await?;
    let held = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM people_sources
         WHERE workspace_id = $1 AND provider = $2 AND chosen_at = $3
           AND (kept_read_began_at IS NULL OR kept_read_began_at <= $4)
         FOR UPDATE",
    )
    .bind(&read.workspace)
    .bind(read.provider.as_str())
    .bind(read.chosen_at)
    .bind(read.began_at)
    .fetch_optional(&mut *connection)
    .await?
    .is_some();
    if !held {
        return Ok(false);
    }
    let connected: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (
             SELECT 1 FROM connector_inventory
             WHERE workspace_id = $1 AND provider = $2
               AND (disconnected_at IS NOT NULL OR connection_generation <> $3))",
    )
    .bind(&read.workspace)
    .bind(read.provider.as_str())
    .bind(read.generation)
    .fetch_one(&mut *connection)
    .await?;
    // A directory lists at least the account that connected it, so an empty list is not an answer.
    let accounts = match result {
        _ if !connected => Err(ReadFailure::NotConnected),
        Ok(accounts) if accounts.is_empty() => Err(ReadFailure::Unavailable),
        Ok(accounts) => Ok(accounts),
        Err(failure) => Err(*failure),
    };
    if let Ok(accounts) = accounts {
        save(connection, read, accounts).await?;
    }
    sqlx::query(
        "UPDATE people_sources
         SET attempted_at = statement_timestamp(),
             kept_read_began_at = $5,
             failure = $2,
             read_at = CASE WHEN $2::text IS NULL THEN statement_timestamp() ELSE read_at END,
             connection_generation = CASE WHEN $2::text IS NULL THEN $3
                                          ELSE connection_generation END,
             next_read_at = statement_timestamp() + make_interval(hours => $4)
         WHERE workspace_id = $1",
    )
    .bind(&read.workspace)
    .bind(accounts.err())
    .bind(read.generation)
    .bind(if accounts.is_ok() {
        FIRST_INTERVAL_HOURS
    } else {
        RETRY_HOURS
    })
    .bind(read.began_at)
    .execute(connection)
    .await?;
    Ok(accounts.is_ok())
}

/// Removes the accounts an erasure marked while the source still listed them, once it no longer does.
/// Somebody who works here again, or to whom the account was given since, keeps it, so that their own
/// departure is asked about. An open legal hold keeps the account until a read after its release.
pub async fn remove_erased(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    for statement in [
        "UPDATE people_source_accounts account SET erased_person_id = NULL
         WHERE account.workspace_id = $1 AND account.provider = $2
           AND account.erased_person_id IS NOT NULL AND EXISTS (
               SELECT 1 FROM policy_directory_people person
               WHERE person.workspace_id = account.workspace_id AND person.active
                 AND (person.id = account.erased_person_id
                      OR person.external_ref = account.provider || ':' || account.account_id
                      OR (account.state = 'active'
                          AND lower(btrim(person.email)) = lower(btrim(account.email)))))",
        "DELETE FROM people_source_accounts account
         USING policy_directory_people person
         WHERE account.workspace_id = $1 AND account.provider = $2 AND account.state = 'deleted'
           AND (person.workspace_id, person.id) = (account.workspace_id, account.erased_person_id)
           AND NOT EXISTS (
               SELECT 1 FROM evidence_legal_holds hold
               WHERE hold.workspace_id = account.workspace_id
                 AND hold.evidence_class = 'people_records' AND hold.released_at IS NULL
                 AND (hold.record_id IS NULL
                      OR hold.record_id IN ('person:' || person.id, 'member:' || person.member_id)))",
    ] {
        sqlx::query(statement)
            .bind(workspace)
            .bind(provider.as_str())
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

async fn save(
    connection: &mut PgConnection,
    read: &Read,
    accounts: &[DirectoryAccount],
) -> Result<(), sqlx::Error> {
    // By ID, so row locks follow one order and an account listed twice is one account.
    let by_id: BTreeMap<&str, &DirectoryAccount> = accounts
        .iter()
        .filter(|account| (1..=ACCOUNT_ID_MAX).contains(&account.id.chars().count()))
        .map(|account| (account.id.as_str(), account))
        .collect();
    let mut rows = Vec::with_capacity(by_id.len());
    for (id, account) in by_id {
        rows.push(serde_json::json!({
            "account_id": id,
            "email": text(account.email.as_deref(), limits::EMAIL_MAX),
            "display_name": text(account.display_name.as_deref(), limits::TITLE_MAX),
            "department": text(account.department.as_deref(), limits::TITLE_MAX),
            "title": text(account.title.as_deref(), limits::TITLE_MAX),
            "state": account.state,
            "source_status": text(Some(&account.source_status), limits::TITLE_MAX)
                .unwrap_or_else(|| "unknown".to_owned()),
            "guest": account.guest,
            "start_date": account.start_date,
            "created_on": account.created_on,
            "state_since": account.state_since,
        }));
    }
    let rows = sqlx::types::Json(rows);
    sqlx::query(
        "INSERT INTO people_source_accounts AS stored
             (workspace_id, provider, account_id, email, display_name, department, title, state,
              source_status, guest, start_date, created_on, state_since)
         SELECT $1, $2, r.account_id, r.email, r.display_name, r.department, r.title, r.state,
                r.source_status, r.guest, r.start_date, r.created_on, r.state_since
         FROM jsonb_to_recordset($3) AS r(account_id text, email text, display_name text,
              department text, title text, state text, source_status text, guest boolean,
              start_date date, created_on date, state_since date)
         ORDER BY r.account_id
         ON CONFLICT (workspace_id, provider, account_id) DO UPDATE SET
             email = EXCLUDED.email, display_name = EXCLUDED.display_name,
             department = EXCLUDED.department, title = EXCLUDED.title, state = EXCLUDED.state,
             source_status = EXCLUDED.source_status, guest = EXCLUDED.guest,
             start_date = EXCLUDED.start_date, created_on = EXCLUDED.created_on,
             state_since = COALESCE(EXCLUDED.state_since,
                 CASE WHEN stored.state = EXCLUDED.state THEN stored.state_since
                      ELSE (statement_timestamp() AT TIME ZONE 'UTC')::date END)",
    )
    .bind(&read.workspace)
    .bind(read.provider.as_str())
    .bind(&rows)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "UPDATE people_source_accounts stored
         SET state = 'deleted', source_status = 'DELETED',
             state_since = (statement_timestamp() AT TIME ZONE 'UTC')::date
         WHERE stored.workspace_id = $1 AND stored.provider = $2 AND stored.state <> 'deleted'
           AND NOT EXISTS (SELECT 1 FROM jsonb_to_recordset($3) AS r(account_id text)
                           WHERE r.account_id = stored.account_id)",
    )
    .bind(&read.workspace)
    .bind(read.provider.as_str())
    .bind(&rows)
    .execute(connection)
    .await?;
    Ok(())
}
