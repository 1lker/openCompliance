//! Judging a custom test against the data the connectors last collected, and recording the result
//! the way a connector's own test records its run. The latest collection has to be complete and
//! recent: anything else is insufficient evidence, whatever the resources listed before say. A test
//! that compares with a second source asks the same of both, and a second source that is not
//! connected or lists nothing decides nothing either.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use unicode_normalization::UnicodeNormalization;
use utoipa::ToSchema;

use super::{
    conditions::{Comparison, Condition, Conditions, Fact, Others, Verdict},
    source::{Field, MatchKey, Place, Source},
};
use crate::{
    aws_connector,
    checks::{CheckStatus, PASS_COUNTS_DAYS, ResultCoverage, source_gone},
    connector_contract::{
        Coverage, CoverageReason, FailingResource, Observation, Outcome, Provider, Target,
        imported::{
            ImportedCheckResult, ImportedCollection, ImportedCollectionRun, ImportedRuleIdentity,
            record_in_tx,
        },
        schedule::POLL_INTERVAL,
    },
    control_register::{PAGE_SIZE, health::source_connected},
    custom_lists::{self, ColumnType, ListRecord, Sent},
    device_roster,
    hr_roster::{self, Latest, Status},
    roster_age,
};
use open_compliance_core::canonical_json::sha256_hex;

/// The version of the judging a receipt names.
const COLLECTOR_VERSION: &str = "custom-test@1";

/// How much newer the people have to be read for a result that finds nothing else new. A list kept
/// by hand is read at every look, so each look would record one.
const PEOPLE_READ_AGAIN_HOURS: i64 = 24;

/// One resource and how the test judges it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomTestResource)]
pub struct Resource {
    /// The resource's record in the asset inventory; for a person, their ID in the source of people;
    /// for a record of a list, its record here.
    pub asset_id: String,
    pub name: String,
    /// The AWS account that holds it; none for a resource of another source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub verdict: Verdict,
    /// The conditions it does not meet, or that its facts leave open.
    pub conditions: Vec<Condition>,
    /// Whether the comparison with the other source is also not met, or open.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub comparison: bool,
}

/// The second source of a test as it was read. It decides nothing unless it was collected whole,
/// recently, and lists something.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomTestComparedSource)]
pub struct ComparedSource {
    /// When it was last collected; null when it is not connected or was never collected.
    #[schema(required = true)]
    pub collected_at: Option<DateTime<Utc>>,
    /// Whether that collection read the whole source.
    pub complete: bool,
    /// Whether that collection was too long ago to count.
    pub outdated: bool,
    /// The AWS accounts that collection did not read whole; empty for another source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_accounts: Vec<String>,
    /// The records it lists.
    pub listed: usize,
    /// Those that do not state what they are matched by. While one of them may count, no resource
    /// is said to have no match.
    pub unmatchable: usize,
    /// The records of either source that share what they are matched by with another record of
    /// their source. It tells none of them apart, so whatever it matches stays undecided.
    #[serde(default)]
    pub shared: usize,
    /// Whether the people come from the very system they are compared with. Each of its accounts
    /// is then also a person, so a match proves nothing.
    #[serde(default)]
    pub same_system: bool,
}

impl ComparedSource {
    fn decides(&self) -> bool {
        self.collected_at.is_some()
            && self.complete
            && !self.outdated
            && !self.same_system
            && self.listed > 0
    }
}

/// What a test found in the data collected last.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomTestEvaluation)]
pub struct Evaluation {
    /// When the source was last collected.
    pub collected_at: DateTime<Utc>,
    /// Whether that collection read the whole source. If not, the result is insufficient evidence.
    pub complete: bool,
    /// The AWS accounts that collection did not read whole; empty for another source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_accounts: Vec<String>,
    /// Whether that collection was too long ago to count. If so, the result is insufficient
    /// evidence.
    pub outdated: bool,
    /// When a member last changed one of the resources in the asset inventory.
    #[schema(required = true)]
    pub decided_at: Option<DateTime<Utc>>,
    /// The second source of a test that compares with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compared: Option<ComparedSource>,
    /// Resources the source lists.
    pub listed: usize,
    /// Those the test applies to: passed, failed and undecided together.
    pub applies: usize,
    pub passed: usize,
    pub failed: usize,
    pub undecided: usize,
    /// A digest of every resource that failed or stays undecided, also of those beyond the ones
    /// listed, so that one taking another's place is a new result.
    #[serde(default)]
    #[schema(required = false)]
    pub open_digest: Option<String>,
    /// The columns that a condition reads and that the list no longer holds as the condition was
    /// written for, so that it decides nothing until the test is edited.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_columns: Vec<ChangedColumn>,
    /// The first resources, failed ones first, then undecided ones. A preview adds passed ones.
    pub resources: Vec<Resource>,
}

/// A list's column that changed since a condition on it was written.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomTestChangedColumn)]
pub struct ChangedColumn {
    pub name: String,
    /// The list that holds it, when the test reads two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_name: Option<String>,
    /// The type of its values now; null when the list is sent without the column.
    #[serde(rename = "type")]
    #[schema(required = true)]
    pub kind: Option<ColumnType>,
}

impl Evaluation {
    /// Whether everything the test reads was read whole and recently enough to decide.
    fn decides(&self) -> bool {
        self.complete
            && !self.outdated
            && self.compared.as_ref().is_none_or(ComparedSource::decides)
    }

    /// The evaluation as its receipt keeps it: without the resources that passed.
    fn without_passed(mut self) -> Self {
        self.resources
            .retain(|resource| resource.verdict != Verdict::Passed);
        self
    }
}

/// An evaluation with everything its receipt needs.
pub(super) struct Judged {
    pub evaluation: Evaluation,
    pub outcome: Outcome,
    /// The latest send of each list the test read.
    sends: Vec<Sent>,
    failing: Vec<FailingResource>,
}

#[derive(FromRow)]
struct AssetRow {
    id: String,
    provider_id: String,
    name: String,
    source: String,
    details: Json<Value>,
    owned: bool,
    scoped: bool,
    classification: Vec<String>,
    /// Whether the source reported a name. Without one the inventory shows an identifier.
    named: bool,
    posture: Option<Json<Value>>,
}

fn text_fact(value: Option<&Value>) -> Fact {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map_or(Fact::Unknown, |text| Fact::Text(text.to_owned()))
}

fn yes_no(value: Option<&Value>) -> Fact {
    value
        .and_then(Value::as_bool)
        .map_or(Fact::Unknown, Fact::YesNo)
}

fn known(present: bool) -> Fact {
    if present { Fact::Set } else { Fact::Unset }
}

impl AssetRow {
    fn fact(&self, condition: &Condition) -> Fact {
        let detail = |key: &str| self.details.get(key);
        let posture = |key: &str| self.posture.as_ref().and_then(|posture| posture.get(key));
        match condition.field {
            Field::Name if !self.named => Fact::Unknown,
            Field::Name => Fact::Text(self.name.clone()),
            Field::Owner => known(self.owned),
            Field::ScopeEntry => known(self.scoped),
            Field::Classification if self.classification.is_empty() => Fact::Unset,
            Field::Classification => Fact::List(self.classification.clone()),
            Field::Visibility => text_fact(detail("visibility")),
            Field::Archived => yes_no(detail("archived")),
            Field::AccountType => text_fact(detail("accountType")),
            Field::Suspended => yes_no(detail("suspended")),
            Field::TwoStepEnrolled => yes_no(detail("twoStepEnrolled")),
            Field::TwoStepEnforced => yes_no(detail("twoStepEnforced")),
            Field::OrgUnit => text_fact(detail("orgUnit")),
            Field::Tag => self.tag(condition.key.as_deref().unwrap_or_default()),
            Field::Region => self
                .source
                .split('/')
                .nth(1)
                .map_or(Fact::Unknown, |region| Fact::Text(region.to_owned())),
            // A device manager names a platform it cannot place `other`.
            Field::Platform => match text_fact(detail("platform")) {
                Fact::Text(platform) if platform == "other" => Fact::Unknown,
                fact => fact,
            },
            Field::DiskEncrypted => yes_no(posture("diskEncrypted")),
            Field::OsVersion => text_fact(posture("osVersion")),
            Field::LastSeenDays => posture("lastSeenAt")
                .and_then(Value::as_str)
                .and_then(|at| at.parse().ok())
                .map_or(Fact::Unknown, Fact::Seen),
            // Only the people and the lists have these.
            Field::EmploymentStatus | Field::Department | Field::Email | Field::Column => {
                Fact::Unknown
            }
        }
    }

    /// What `key` matches this resource by; `None` when the source did not report it.
    fn key(&self, key: MatchKey) -> Option<String> {
        match key {
            MatchKey::Email => Some(&self.name).filter(|name| self.named && name.contains('@')),
            MatchKey::Name => Some(&self.name).filter(|_| self.named),
            MatchKey::SerialNumber => {
                return self
                    .details
                    .get("serialNumber")
                    .and_then(Value::as_str)
                    .and_then(device_roster::real_serial)
                    .and_then(match_text);
            }
        }
        .and_then(|name| match_text(name))
    }

    /// The tag `key`, unless the resource's tags could not be read.
    fn tag(&self, key: &str) -> Fact {
        let Some(tags) = self.details.get("tags").and_then(Value::as_array) else {
            return Fact::Unknown;
        };
        tags.iter()
            .filter_map(Value::as_str)
            .find_map(|tag| tag.strip_prefix(key)?.strip_prefix('='))
            .map_or(Fact::Unset, |value| Fact::Text(value.to_owned()))
    }
}

/// `text` as it is matched, or `None` when nothing is left of it: what looks the same to a reader
/// is the same, however its accents are encoded and its spaces are doubled.
fn match_text(text: &str) -> Option<String> {
    let text: String = text.nfc().flat_map(char::to_lowercase).collect();
    let words: Vec<&str> = text.split_whitespace().collect();
    let text = words.join(" ");
    Some(text.trim_end_matches(['.', ' ']).to_owned()).filter(|text| !text.is_empty())
}

/// One person of the workspace's source of people. Somebody whose records conflict has no known
/// status or department.
struct PersonRow {
    id: String,
    /// What a result calls them. The source of people gives no names.
    label: String,
    email: Option<String>,
    status: Option<Status>,
    department: Option<String>,
}

impl PersonRow {
    fn fact(&self, condition: &Condition) -> Fact {
        let text = |value: Option<&String>| {
            value
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .map_or(Fact::Unknown, |value| Fact::Text(value.to_owned()))
        };
        match condition.field {
            Field::EmploymentStatus => match self.status {
                Some(Status::Active) => Fact::Text("active".to_owned()),
                Some(Status::NotStarted) => Fact::Text("not_started".to_owned()),
                Some(Status::Leaver) => Fact::Text("leaver".to_owned()),
                Some(Status::Other) | None => Fact::Unknown,
            },
            Field::Department => text(self.department.as_ref()),
            Field::Email => text(self.email.as_ref()),
            _ => Fact::Unknown,
        }
    }
}

/// The people a people test would judge by now, or `None` when the workspace has no source of
/// people. Whoever the systems disagree about is listed once, with nothing known but the email.
async fn people(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Collected>, sqlx::Error> {
    let Latest::One(recorded) =
        hr_roster::latest_for_checks_of_any_age(connection, workspace).await?
    else {
        return Ok(None);
    };
    let providers = recorded.providers();
    let roster = recorded.roster;
    let now = Utc::now();
    let conflicting: HashSet<String> = roster
        .conflicts
        .iter()
        .filter_map(|conflict| match_text(&conflict.work_email))
        .collect();
    let mut people: Vec<PersonRow> = roster
        .people
        .into_iter()
        .filter(|person| {
            person
                .work_email
                .as_deref()
                .and_then(match_text)
                .is_none_or(|email| !conflicting.contains(&email))
        })
        .map(|person| PersonRow {
            label: person
                .work_email
                .clone()
                .filter(|email| !email.trim().is_empty())
                .unwrap_or_else(|| format!("ID {}", person.id)),
            id: person.id,
            email: person.work_email,
            status: Some(person.status),
            department: person.department,
        })
        .collect();
    people.extend(
        roster
            .conflicts
            .into_iter()
            .enumerate()
            .map(|(at, conflict)| PersonRow {
                id: format!("conflict-{at}"),
                label: conflict.work_email.clone(),
                // A conflict about somebody without an email says so in its place.
                email: Some(conflict.work_email).filter(|email| email.contains('@')),
                status: None,
                department: None,
            }),
    );
    people.sort_by(|a, b| (&a.email, &a.id).cmp(&(&b.email, &b.id)));
    Ok(Some(Collected {
        collected_at: roster.as_of,
        complete: roster.complete,
        outdated: roster_age::outdated(roster.as_of, now)
            || roster
                .sources
                .iter()
                .any(|source| roster_age::outdated(source.as_of, now)),
        sources: Vec::new(),
        unread: Vec::new(),
        people,
        sent: None,
        people_from: providers,
    }))
}

impl ListRecord {
    fn fact(&self, condition: &Condition) -> Fact {
        let text = |value: Option<&String>| {
            value.map_or(Fact::Unknown, |value| Fact::Text(value.to_owned()))
        };
        match condition.field {
            Field::Name => text(self.name.as_ref()),
            Field::Email => text(self.email.as_ref()),
            // A column the record leaves out is unknown; one it sends empty is known to be empty.
            Field::Column => match condition.key.as_ref().and_then(|key| self.fields.get(key)) {
                None => Fact::Unknown,
                Some(Value::Bool(value)) => Fact::YesNo(*value),
                Some(Value::Number(value)) => value.as_f64().map_or(Fact::Unknown, Fact::Number),
                Some(Value::String(value)) if !value.trim().is_empty() => {
                    Fact::Text(value.trim().to_owned())
                }
                Some(_) => Fact::Unset,
            },
            _ => Fact::Unknown,
        }
    }

    fn key(&self, key: MatchKey) -> Option<String> {
        match key {
            MatchKey::Email => &self.email,
            MatchKey::Name => &self.name,
            MatchKey::SerialNumber => {
                let serial = self.serial_number.as_deref();
                return serial
                    .and_then(device_roster::real_serial)
                    .and_then(match_text);
            }
        }
        .as_deref()
        .and_then(match_text)
    }
}

/// One record of a source, whichever it is.
enum Record {
    Asset(Box<AssetRow>),
    Person(PersonRow),
    Listed(Box<ListRecord>),
}

impl Record {
    fn id(&self) -> &str {
        match self {
            Self::Asset(asset) => &asset.id,
            Self::Person(person) => &person.id,
            Self::Listed(record) => &record.id,
        }
    }

    /// The ID its source gives it.
    fn provider_id(&self) -> &str {
        match self {
            Self::Asset(asset) => &asset.provider_id,
            Self::Person(person) => &person.id,
            Self::Listed(record) => &record.record_key,
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Asset(asset) => &asset.name,
            Self::Person(person) => &person.label,
            Self::Listed(record) => record
                .name
                .as_deref()
                .or(record.email.as_deref())
                .unwrap_or(&record.record_key),
        }
    }

    fn fact(&self, condition: &Condition) -> Fact {
        match self {
            Self::Asset(asset) => asset.fact(condition),
            Self::Person(person) => person.fact(condition),
            Self::Listed(record) => record.fact(condition),
        }
    }

    fn key(&self, key: MatchKey) -> Option<String> {
        match (self, key) {
            (Self::Asset(asset), key) => asset.key(key),
            (Self::Person(person), MatchKey::Email) => person.email.as_deref().and_then(match_text),
            (Self::Person(_), _) => None,
            (Self::Listed(record), key) => record.key(key),
        }
    }
}

/// What each record of the judged source is matched by, and how many share it with another one. A
/// name or number that two records have tells neither apart, so it matches nothing.
fn own_keys(records: &[Record], key: MatchKey) -> (Vec<Option<String>>, usize) {
    let mut keys: Vec<Option<String>> = records.iter().map(|record| record.key(key)).collect();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for key in keys.iter().flatten() {
        *seen.entry(key.clone()).or_default() += 1;
    }
    let mut shared = 0;
    for key in &mut keys {
        shared += usize::from(key.take_if(|key| seen[key.as_str()] > 1).is_some());
    }
    (keys, shared)
}

/// A digest of what failed or stays undecided, or `None` when nothing does.
fn open_digest(resources: &[Resource]) -> Option<String> {
    let mut open: Vec<String> = resources
        .iter()
        .filter(|resource| resource.verdict != Verdict::Passed)
        .map(|resource| {
            let Resource {
                asset_id,
                verdict,
                conditions,
                comparison,
                ..
            } = resource;
            format!("{asset_id:?} {verdict:?} {conditions:?} {comparison}")
        })
        .collect();
    open.sort_unstable();
    (!open.is_empty()).then(|| sha256_hex(open.join("\n").as_bytes()))
}

/// The state of a source's latest collection.
#[derive(FromRow)]
pub(super) struct Collected {
    pub collected_at: DateTime<Utc>,
    pub complete: bool,
    /// Whether it is older than a result may be to still count.
    #[sqlx(skip)]
    pub outdated: bool,
    #[sqlx(skip)]
    people: Vec<PersonRow>,
    /// The send that a list of the workspace's own holds.
    #[sqlx(skip)]
    sent: Option<Sent>,
    /// The systems the people come from; empty for another source.
    #[sqlx(skip)]
    people_from: Vec<Provider>,
    sources: Vec<String>,
    /// The AWS accounts with a listing it did not read, by ID.
    unread: Vec<String>,
}

/// How evidence names each AWS account ever added to the workspace, by ID.
async fn account_names(
    connection: &mut PgConnection,
    workspace: &str,
    source: Source,
) -> Result<HashMap<String, String>, sqlx::Error> {
    if source.provider() != Provider::Aws {
        return Ok(HashMap::new());
    }
    aws_connector::accounts::target_names(connection, workspace).await
}

/// The name in `names`, or the one evidence gives the connection's own account.
fn account_name(names: &HashMap<String, String>, account_id: &str) -> String {
    names
        .get(account_id)
        .cloned()
        .unwrap_or_else(|| aws_connector::accounts::target_name(account_id, None))
}

/// The latest send of a list as a collection; `None` before the first one. It is whole when its
/// sender said so and no record was erased since.
fn list_collected(sent: Option<Sent>) -> Option<Collected> {
    let sent = sent?;
    Some(Collected {
        collected_at: sent.read_at,
        complete: sent.complete && !sent.erased,
        outdated: sent.outdated(),
        people: Vec::new(),
        people_from: Vec::new(),
        sources: Vec::new(),
        unread: Vec::new(),
        sent: Some(sent),
    })
}

/// The latest collection of `source`, or `None` when it was never collected or its connector is
/// gone since ([`source_gone`]). A listing the latest collection no longer reads, such as a region
/// taken out of the selection, does not count. The people are read as a people test reads them.
pub(super) async fn collected(
    connection: &mut PgConnection,
    workspace: &str,
    Place { source, list }: Place,
) -> Result<Option<Collected>, sqlx::Error> {
    if source == Source::CustomList {
        let sent = custom_lists::latest_send(connection, workspace, list, false).await?;
        return Ok(list_collected(sent));
    }
    if source == Source::People {
        return people(connection, workspace).await;
    }
    let disconnected = source_gone("$1", "$2", "attempted_at", "statement_timestamp()");
    let latest: Option<Collected> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH latest AS (
             SELECT source, complete, attempted_at,
                    max(attempted_at) OVER () AS collected_at
             FROM asset_syncs
             WHERE workspace_id = $1 AND provider = $2 AND kind = $3
               AND NOT {disconnected}
         ), listings AS (
             -- A failed read of a whole AWS account names no service.
             SELECT * FROM latest
             WHERE attempted_at = collected_at
               AND ($4::text IS NULL OR split_part(source, '/', 3) = $4 OR strpos(source, '/') = 0)
         )
         SELECT collected_at, bool_and(complete) AS complete, array_agg(source) AS sources,
                COALESCE(array_agg(DISTINCT split_part(source, '/', 1))
                    FILTER (WHERE $2 = 'aws' AND NOT complete), '{{}}') AS unread
         FROM listings GROUP BY collected_at",
    )))
    .bind(workspace)
    .bind(source.provider().as_str())
    .bind(source.kind())
    .bind(source.service())
    .fetch_optional(connection)
    .await?;
    let oldest = Utc::now() - Duration::days(i64::from(PASS_COUNTS_DAYS));
    Ok(latest.map(|collected| Collected {
        outdated: collected.collected_at < oldest,
        ..collected
    }))
}

/// Whether `source`, which has no collection that counts, is connected all the same and waits for
/// its next read: it was never read, or not since its connector was connected again. A list is
/// never waited for, since its sender decides when it comes.
pub(super) async fn awaits_read(
    connection: &mut PgConnection,
    workspace: &str,
    source: Source,
) -> Result<bool, sqlx::Error> {
    if source == Source::CustomList {
        return Ok(false);
    }
    if source == Source::People {
        let (latest, active) =
            hr_roster::latest_with_active_providers(connection, workspace).await?;
        return Ok(matches!(latest, Latest::None) && !active.is_empty());
    }
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {connected} AND NOT EXISTS (
             SELECT 1 FROM asset_syncs
             WHERE workspace_id = $1 AND provider = $2 AND kind = $3 AND NOT {gone})",
        connected = source_connected("$1", "$2"),
        gone = source_gone("$1", "$2", "attempted_at", "statement_timestamp()"),
    )))
    .bind(workspace)
    .bind(source.provider().as_str())
    .bind(source.kind())
    .fetch_one(connection)
    .await
}

/// What a test reads: its source's latest collection and, when it compares with a second source,
/// that one's.
pub(super) struct Read {
    collected: Collected,
    compared: Option<(Place, Option<Collected>)>,
    decided_at: Option<DateTime<Utc>>,
}

impl Read {
    /// Whether every source the test names is connected and was collected.
    pub fn has_every_source(&self) -> bool {
        self.compared
            .as_ref()
            .is_none_or(|(_, collected)| collected.is_some())
    }

    /// Whether `last` was judged on the same collections.
    fn is_same_as(&self, last: &Evaluation) -> bool {
        let same = |collected: &Collected, at, complete, outdated, unread: &[String]| {
            collected.collected_at == at
                && collected.complete == complete
                && collected.outdated == outdated
                && collected.unread.len() == unread.len()
        };
        let compared = match (&self.compared, &last.compared) {
            (None, None) => true,
            (Some((_, None)), Some(last)) => last.collected_at.is_none(),
            (Some((_, Some(now))), Some(last)) => last.collected_at.is_some_and(|at| {
                same(now, at, last.complete, last.outdated, &last.unread_accounts)
            }),
            _ => false,
        };
        compared
            && self.decided_at == last.decided_at
            && same(
                &self.collected,
                last.collected_at,
                last.complete,
                last.outdated,
                &last.unread_accounts,
            )
    }
}

/// Reads what `conditions` name; `None` when the source the test judges has no collection.
pub(super) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
    conditions: &Conditions,
) -> Result<Option<Read>, sqlx::Error> {
    let Some(collected) = collected(connection, workspace, conditions.place()).await? else {
        return Ok(None);
    };
    let mut decided = decided_at(connection, workspace, conditions.source, &collected).await?;
    let compared = match &conditions.compared_with {
        None => None,
        Some(comparison) => {
            let other = self::collected(connection, workspace, comparison.place()).await?;
            if let Some(other) = &other {
                decided =
                    decided.max(decided_at(connection, workspace, comparison.source, other).await?);
            }
            Some((comparison.place(), other))
        }
    };
    Ok(Some(Read {
        collected,
        compared,
        decided_at: decided,
    }))
}

/// SQL: the assets of a collection: `$1` is the workspace, `$2` the provider, `$3` the kind and
/// `$4` the listings.
const COLLECTED_ASSETS: &str = "FROM assets asset
     WHERE asset.workspace_id = $1 AND asset.provider = $2 AND asset.kind = $3
       AND asset.source = ANY($4)";

/// When a member last changed one of the collection's assets, decided a GitHub repository's scope
/// or removed an AWS account from it. A link to a risk changes nothing a test reads.
async fn decided_at(
    connection: &mut PgConnection,
    workspace: &str,
    source: Source,
    collected: &Collected,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    if matches!(source, Source::People | Source::CustomList) {
        return Ok(None);
    }
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT GREATEST(
             (SELECT max(event.at) FROM asset_events event
              WHERE event.workspace_id = $1 AND event.member_id IS NOT NULL
                AND event.event NOT IN ('risk_linked', 'risk_unlinked')
                AND event.asset_id IN (SELECT asset.id {COLLECTED_ASSETS})),
             (SELECT max(repo.decided_at) FROM github_repositories repo
              WHERE repo.workspace_id = $1 AND $2 = 'github'
                AND repo.installation_id::text = ANY($4)),
             (SELECT max(account.removed_at) FROM aws_accounts account
              WHERE account.workspace_id = $1 AND $2 = 'aws'))"
    )))
    .bind(workspace)
    .bind(source.provider().as_str())
    .bind(source.kind())
    .bind(&collected.sources)
    .fetch_one(connection)
    .await
}

/// The active records of a collection, by name.
async fn records(
    connection: &mut PgConnection,
    workspace: &str,
    Place { source, list }: Place,
    collected: &mut Collected,
) -> Result<Vec<Record>, sqlx::Error> {
    if source == Source::CustomList {
        // Held until the result is stored, so a send that arrives meanwhile waits: the records read
        // next are those of the send the result names.
        let sent = custom_lists::latest_send(connection, workspace, list, true).await?;
        if let Some(latest) = list_collected(sent) {
            *collected = latest;
        }
        let records = custom_lists::records(connection, workspace, list).await?;
        return Ok(records
            .into_iter()
            .map(|record| Record::Listed(Box::new(record)))
            .collect());
    }
    if source == Source::People {
        let people = std::mem::take(&mut collected.people);
        return Ok(people.into_iter().map(Record::Person).collect());
    }
    let assets: Vec<AssetRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT asset.id::text AS id, asset.provider_id, asset.name, asset.source, asset.details,
                asset.owner_member_id IS NOT NULL AS owned, asset.classification,
                CASE WHEN $2 = 'github' THEN EXISTS (
                         SELECT 1 FROM github_repositories repo
                         WHERE repo.workspace_id = $1 AND repo.installation_id::text = asset.source
                           AND repo.repository_id::text = asset.provider_id
                           AND repo.decision = 'selected')
                     ELSE asset.scope_entry_id IS NOT NULL END AS scoped,
                CASE WHEN $3 = 'device' THEN EXISTS (
                         SELECT 1 FROM device_rosters roster
                         CROSS JOIN LATERAL jsonb_array_elements(
                             CASE WHEN jsonb_typeof(roster.roster->'devices') = 'array'
                                  THEN roster.roster->'devices' ELSE '[]'::jsonb END) device
                         WHERE roster.workspace_id = $1 AND roster.provider = $2
                           AND device->>'id' = asset.provider_id
                           AND btrim(device->>'hostname') <> '')
                     ELSE NOT $5 OR asset.name <> asset.provider_id END AS named,
                posture.item AS posture
         {}
         ORDER BY asset.name, asset.id",
        COLLECTED_ASSETS.replacen(
            "FROM assets asset",
            "FROM assets asset
             LEFT JOIN LATERAL (
                 SELECT item FROM device_rosters roster
                 CROSS JOIN LATERAL jsonb_array_elements(
                     CASE WHEN jsonb_typeof(roster.postures) = 'array' THEN roster.postures
                          ELSE '[]'::jsonb END) item
                 WHERE roster.workspace_id = $1 AND roster.provider = $2 AND $3 = 'device'
                   AND item->>'deviceId' = asset.provider_id
                 LIMIT 1
             ) posture ON TRUE",
            1
        ) + " AND asset.state = 'active'"
    )))
    .bind(workspace)
    .bind(source.provider().as_str())
    .bind(source.kind())
    .bind(&collected.sources)
    .bind(source.may_lack_name())
    .fetch_all(connection)
    .await?;

    Ok(assets
        .into_iter()
        .map(|asset| Record::Asset(Box::new(asset)))
        .collect())
}

/// How evidence names the AWS accounts a collection did not read whole.
fn unread_names(names: &HashMap<String, String>, collected: &Collected) -> Vec<String> {
    collected
        .unread
        .iter()
        .map(|account| account_name(names, account))
        .collect()
}

/// Adds the columns that `conditions` read and that the send of `read` no longer holds, or holds
/// with values of another type.
fn note_changed_columns(
    changed: &mut Vec<ChangedColumn>,
    conditions: &[Condition],
    records: &[Record],
    read: &Collected,
    names_list: bool,
) {
    let Some(sent) = read.sent.as_ref().filter(|_| !records.is_empty()) else {
        return;
    };
    for condition in conditions {
        let Some(name) = condition
            .key
            .as_ref()
            .filter(|_| condition.field == Field::Column)
        else {
            continue;
        };
        let column = sent.columns.iter().find(|column| column.name == *name);
        let is_other_type = |record: &Record| condition.is_other_type(&record.fact(condition));
        if column.is_some() && !records.iter().any(is_other_type) {
            continue;
        }
        let column = ChangedColumn {
            name: name.clone(),
            list_name: names_list.then(|| sent.name.clone()),
            kind: column.and_then(|column| column.kind),
        };
        if !changed.contains(&column) {
            changed.push(column);
        }
    }
}

/// Judges every resource of what was read.
pub(super) async fn judge(
    connection: &mut PgConnection,
    workspace: &str,
    conditions: &Conditions,
    read: Read,
) -> Result<Judged, sqlx::Error> {
    let source = conditions.source;
    let Read {
        mut collected,
        compared,
        decided_at,
    } = read;
    let names = account_names(connection, workspace, source).await?;
    let listed = records(connection, workspace, conditions.place(), &mut collected).await?;
    let mut changed_columns = Vec::new();
    let reads_two_lists = source == Source::CustomList
        && conditions
            .compared_with
            .as_ref()
            .is_some_and(|comparison| comparison.source == Source::CustomList);
    for group in [&conditions.applies_to, &conditions.passes_when] {
        note_changed_columns(
            &mut changed_columns,
            group,
            &listed,
            &collected,
            reads_two_lists,
        );
    }
    let mut sends: Vec<Sent> = collected.sent.take().into_iter().collect();
    let mut others = Others::default();
    let compared = match (&conditions.compared_with, compared) {
        (Some(comparison), Some((other, Some(mut read)))) => {
            let names = account_names(connection, workspace, other.source).await?;
            let listed = records(connection, workspace, other, &mut read).await?;
            note_changed_columns(
                &mut changed_columns,
                &comparison.having,
                &listed,
                &read,
                reads_two_lists,
            );
            sends.extend(read.sent.take());
            let keys: Vec<Option<String>> = listed
                .iter()
                .map(|record| record.key(comparison.match_by))
                .collect();
            let mut summary = ComparedSource {
                collected_at: Some(read.collected_at),
                complete: read.complete,
                outdated: read.outdated,
                unread_accounts: unread_names(&names, &read),
                listed: listed.len(),
                unmatchable: keys.iter().filter(|key| key.is_none()).count(),
                shared: 0,
                same_system: collected.people_from.contains(&other.source.provider())
                    || read.people_from.contains(&source.provider()),
            };
            for (record, key) in listed.iter().zip(keys) {
                let counts =
                    comparison.counts(|condition| record.fact(condition), read.collected_at);
                others.add(key, counts);
            }
            summary.shared = others.shared();
            Some(summary)
        }
        (Some(_), _) => Some(ComparedSource::default()),
        (None, _) => None,
    };
    let mut evaluation = Evaluation {
        collected_at: collected.collected_at,
        complete: collected.complete,
        unread_accounts: unread_names(&names, &collected),
        outdated: collected.outdated,
        decided_at,
        compared,
        listed: listed.len(),
        applies: 0,
        passed: 0,
        failed: 0,
        undecided: 0,
        open_digest: None,
        changed_columns,
        resources: Vec::new(),
    };
    // Nothing is said about a match in a source that decides nothing.
    let can_compare = evaluation
        .compared
        .as_ref()
        .is_none_or(ComparedSource::decides);
    let (keys, shared) = conditions.compared_with.as_ref().map_or_else(
        || (vec![None; listed.len()], 0),
        |comparison| own_keys(&listed, comparison.match_by),
    );
    if let Some(compared) = &mut evaluation.compared {
        compared.shared += shared;
    }
    let mut failing = Vec::new();
    for (record, key) in listed.iter().zip(keys) {
        let met = conditions.compared_with.as_ref().map(|comparison| {
            can_compare
                .then(|| comparison.judge(key.as_deref(), &others))
                .flatten()
        });
        let (verdict, open, comparison) = conditions.judge(
            |condition| record.fact(condition),
            collected.collected_at,
            met,
        );
        match verdict {
            Verdict::LeftOut => continue,
            Verdict::Passed => evaluation.passed += 1,
            Verdict::Undecided => evaluation.undecided += 1,
            Verdict::Failed => {
                evaluation.failed += 1;
                failing.push(FailingResource::new(record.provider_id(), record.name()));
            }
        }
        evaluation.applies += 1;
        evaluation.resources.push(Resource {
            asset_id: record.id().to_owned(),
            name: record.name().to_owned(),
            account: match record {
                Record::Asset(asset) if source.provider() == Provider::Aws => asset
                    .source
                    .split('/')
                    .next()
                    .map(|account| account_name(&names, account)),
                _ => None,
            },
            verdict,
            conditions: open,
            comparison,
        });
    }
    evaluation.open_digest = open_digest(&evaluation.resources);
    evaluation
        .resources
        .sort_by_key(|resource| match resource.verdict {
            Verdict::Failed => 0,
            Verdict::Undecided => 1,
            _ => 2,
        });
    evaluation.resources.truncate(PAGE_SIZE);
    let nothing_sent = source == Source::CustomList && evaluation.listed == 0;
    let outcome = if !evaluation.decides() || nothing_sent {
        Outcome::InsufficientEvidence
    } else if evaluation.failed > 0 {
        Outcome::Failed
    } else if evaluation.undecided > 0 {
        Outcome::InsufficientEvidence
    } else if evaluation.passed > 0 {
        Outcome::Passed
    } else {
        Outcome::NotApplicable
    };
    Ok(Judged {
        evaluation,
        outcome,
        sends,
        failing,
    })
}

/// The definition a result is recorded under.
#[derive(FromRow)]
struct Definition {
    title: String,
    version: i32,
    passes_when: String,
    conditions: Json<Conditions>,
}

pub(super) fn status(outcome: Outcome) -> CheckStatus {
    match outcome {
        Outcome::Passed => CheckStatus::Passed,
        Outcome::Failed => CheckStatus::Failed,
        Outcome::InsufficientEvidence => CheckStatus::InsufficientEvidence,
        Outcome::NotApplicable => CheckStatus::NotApplicable,
    }
}

/// The most accounts [`not_whole`] names, so the sentence fits
/// `custom_rule_results.coverage_reason` however many accounts were not read.
const UNREAD_ACCOUNTS_NAMED: usize = 3;

/// What a collection left unread, naming the first AWS accounts it did not read whole.
fn not_whole(collection: &str, unread: &[String]) -> String {
    let named = unread[..unread.len().min(UNREAD_ACCOUNTS_NAMED)].join(", ");
    match unread.len().saturating_sub(UNREAD_ACCOUNTS_NAMED) {
        _ if unread.is_empty() => format!("{collection} did not read the whole source."),
        0 => format!("{collection} did not read all of {named}."),
        more => format!("{collection} did not read all of {named} and {more} more."),
    }
}

/// Why the result is insufficient evidence whatever the resources say: what is wrong with either
/// source. `None` when both decide.
fn shortfall(evaluation: &Evaluation, conditions: &Conditions) -> Option<String> {
    let mut faults = Vec::new();
    if !evaluation.complete {
        faults.push(not_whole(
            "The latest collection",
            &evaluation.unread_accounts,
        ));
    } else if evaluation.outdated {
        faults.push("The latest collection is too old to count.".to_owned());
    } else if conditions.source == Source::CustomList && evaluation.listed == 0 {
        faults.push("The latest send holds no records.".to_owned());
    }
    if let (Some(compared), Some(comparison)) = (&evaluation.compared, &conditions.compared_with) {
        let (_, plural) = comparison.names();
        let collection = format!("The latest collection of {plural}");
        if compared.collected_at.is_none() {
            faults.push(format!("There is no list of {plural} to compare with."));
        } else if compared.same_system {
            faults.push(
                "The people come from the system they are compared with, so a match proves nothing."
                    .to_owned(),
            );
        } else if !compared.complete {
            faults.push(not_whole(&collection, &compared.unread_accounts));
        } else if compared.outdated {
            faults.push(format!("{collection} is too old to count."));
        } else if compared.listed == 0 {
            faults.push(format!("{collection} lists nothing to compare with."));
        }
    }
    (!faults.is_empty()).then(|| faults.join(" "))
}

fn summary(evaluation: &Evaluation, conditions: &Conditions) -> String {
    let (_, plural) = conditions.names();
    let mut judged = format!(
        "{} {plural} listed; the test applies to {}: {} passed, {} failed, {} undecided.",
        evaluation.listed,
        evaluation.applies,
        evaluation.passed,
        evaluation.failed,
        evaluation.undecided
    );
    for column in &evaluation.changed_columns {
        let list = column
            .list_name
            .as_ref()
            .map_or_else(String::new, |list| format!(" of \"{list}\""));
        let now = column.kind.map_or_else(
            || "is no longer sent".to_owned(),
            |kind| format!("holds {} now", kind.text()),
        );
        judged += &format!(
            " The column \"{}\"{list} {now}, so the test has to be edited.",
            column.name
        );
    }
    match shortfall(evaluation, conditions) {
        Some(faults) => format!("{faults} Of the resources: {judged}"),
        None => judged,
    }
}

/// Judges the test `rule_id` in the caller's transaction and records the result, unless nothing
/// changed since its last one: no newer collection, none grown too old, no member's change to a
/// resource and no newer version. A retired test, one a script reports and a source without a
/// collection record nothing.
/// Returns whether it recorded a result.
pub(super) async fn run(
    connection: &mut PgConnection,
    workspace: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    let Some(definition) = sqlx::query_as::<_, Definition>(
        "SELECT title, version, passes_when, conditions FROM custom_rules
         WHERE workspace_id = $1 AND id = $2 AND retired_at IS NULL AND conditions IS NOT NULL
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(rule_id)
    .fetch_optional(&mut *connection)
    .await?
    else {
        return Ok(false);
    };
    let last: Option<(i32, Json<Evaluation>)> = sqlx::query_as(
        "SELECT result.rule_version, result.evaluation FROM custom_rule_results result
         JOIN checks ON (checks.workspace_id, checks.id) = (result.workspace_id, result.check_id)
         WHERE result.workspace_id = $1 AND result.rule_id = $2 AND result.evaluation IS NOT NULL
         ORDER BY checks.checked_at DESC, checks.id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(rule_id)
    .fetch_optional(&mut *connection)
    .await?;
    let last = last
        .filter(|(version, _)| *version == definition.version)
        .map(|(_, Json(last))| last);
    let conditions = &definition.conditions;
    let read = match (read(connection, workspace, conditions).await?, &last) {
        (Some(read), _) => read,
        // A connector that is gone takes its results along; the people have none, so a test of them
        // says itself that they are no longer there.
        (None, Some(last)) if conditions.source == Source::People => Read {
            collected: Collected {
                collected_at: last.collected_at,
                complete: false,
                outdated: false,
                people: Vec::new(),
                sent: None,
                people_from: Vec::new(),
                sources: Vec::new(),
                unread: Vec::new(),
            },
            compared: match &conditions.compared_with {
                Some(with) => Some((
                    with.place(),
                    collected(connection, workspace, with.place()).await?,
                )),
                None => None,
            },
            decided_at: None,
        },
        (None, _) => return Ok(false),
    };
    if last.as_ref().is_some_and(|last| read.is_same_as(last)) && !reads_people(conditions) {
        return Ok(false);
    }
    let judged = judge(connection, workspace, conditions, read).await?;
    if let Some(last) = last
        && reads_people(conditions)
        && finds_the_same(conditions, &last, &judged.evaluation)
    {
        return Ok(false);
    }
    record(connection, workspace, rule_id, &definition, judged).await?;
    Ok(true)
}

fn reads_people(conditions: &Conditions) -> bool {
    let compared = conditions.compared_with.as_ref();
    conditions.source == Source::People
        || compared.is_some_and(|with| with.source == Source::People)
}

/// Whether a test that reads the people finds what its last result says, on no newer collection of
/// another source and on people read less than [`PEOPLE_READ_AGAIN_HOURS`] later.
fn finds_the_same(conditions: &Conditions, last: &Evaluation, now: &Evaluation) -> bool {
    let is_new =
        |source: Source, last: Option<DateTime<Utc>>, now: Option<DateTime<Utc>>| match (last, now)
        {
            (Some(last), Some(now)) if source == Source::People => {
                now - last >= Duration::hours(PEOPLE_READ_AGAIN_HOURS)
            }
            (last, now) => last != now,
        };
    let read_at = |evaluation: &Evaluation| {
        evaluation
            .compared
            .as_ref()
            .and_then(|compared| compared.collected_at)
    };
    if is_new(
        conditions.source,
        Some(last.collected_at),
        Some(now.collected_at),
    ) || conditions
        .compared_with
        .as_ref()
        .is_some_and(|with| is_new(with.source, read_at(last), read_at(now)))
    {
        return false;
    }
    let mut now = now.clone().without_passed();
    now.collected_at = last.collected_at;
    if let Some(compared) = &mut now.compared {
        compared.collected_at = read_at(last);
    }
    now == *last
}

async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    rule_id: &str,
    definition: &Definition,
    judged: Judged,
) -> Result<(), sqlx::Error> {
    let Judged {
        evaluation,
        outcome,
        sends,
        failing,
    } = judged;
    let evaluation = evaluation.without_passed();
    let conditions = &definition.conditions;
    let source = conditions.source;
    let (_, plural) = conditions.names();
    // The database keeps microseconds: a finer time would read back as another one.
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *connection)
        .await?;
    let description = summary(&evaluation, conditions);
    let inventory = match source {
        Source::People => "people roster",
        Source::CustomList => "custom lists",
        _ => "asset inventory",
    };
    let fact = |key: String, label: &str, detail: String, observed_at| Observation {
        key,
        label: label.to_owned(),
        detail,
        source: format!("Open Compliance {inventory}"),
        observed_at,
    };
    let mut observations = vec![
        fact(
            "collection".to_owned(),
            "Collected",
            description.clone(),
            evaluation.collected_at,
        ),
        fact(
            "definition".to_owned(),
            "Passes when",
            format!("Version {}. {}", definition.version, definition.passes_when),
            now,
        ),
    ];
    if let (Some(compared), Some(comparison)) = (&evaluation.compared, &conditions.compared_with)
        && let Some(read_at) = compared.collected_at
    {
        let (_, others) = comparison.names();
        observations.push(fact(
            "compared-with".to_owned(),
            "Compared with",
            format!(
                "{} {others} listed, {} of them without the {key} they are matched by. Records of \
                 either source that share their {key} with another one and so match nothing: {}.",
                compared.listed,
                compared.unmatchable,
                compared.shared,
                key = comparison.match_by.text()
            ),
            read_at,
        ));
    }
    observations.extend(sends.iter().map(|sent| {
        fact(
            format!("sent-{}", sent.list_id),
            "Sent by",
            sent.statement(),
            sent.read_at,
        )
    }));
    observations.extend(evaluation.resources.iter().map(|resource| {
        let comparison = conditions.compared_with.as_ref();
        let conditions: Vec<String> = resource
            .conditions
            .iter()
            .map(Condition::sentence)
            .chain(
                comparison
                    .filter(|_| resource.comparison)
                    .map(Comparison::sentence),
            )
            .collect();
        let conditions = conditions.join("; ");
        let found = if resource.verdict == Verdict::Failed {
            format!("Not met: {conditions}.")
        } else {
            format!("Could not be decided: {conditions}.")
        };
        fact(
            format!("resource-{}", resource.asset_id),
            &resource.name,
            match &resource.account {
                Some(account) => format!("{account}. {found}"),
                None => found,
            },
            evaluation.collected_at,
        )
    }));
    let shortfall = shortfall(&evaluation, conditions);
    let read = shortfall.is_none();
    let coverage = if read {
        Coverage::complete()
    } else {
        Coverage::interrupted(evaluation.listed > 0, CoverageReason::SourceUnavailable)
    };
    let result = ImportedCheckResult::new(
        ImportedCollection {
            rule: ImportedRuleIdentity {
                id: rule_id.to_owned(),
                version: format!("{rule_id}@{}", definition.version),
                provider: source.provider(),
                permissions: Vec::new(),
                check_prefix: "custom-test".to_owned(),
                title: definition.title.clone(),
                statement: definition.passes_when.clone(),
            },
            target: Target {
                id: inventory.replace(' ', "-"),
                name: plural.clone(),
            },
            run: ImportedCollectionRun {
                requested_scope: std::iter::once(conditions.names())
                    .chain(conditions.compared_with.as_ref().map(Comparison::names))
                    .map(|(_, plural)| plural)
                    .collect(),
                window_from: None,
                as_of: evaluation.collected_at,
                collector_version: COLLECTOR_VERSION.to_owned(),
                started_at: now,
                finished_at: now,
            },
            coverage,
        },
        outcome,
        observations,
        description,
    )
    .with_failures(failing, evaluation.applies);
    let check_id = record_in_tx(connection, workspace, &result)
        .await
        .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
    sqlx::query(
        "INSERT INTO custom_rule_results (workspace_id, check_id, rule_id, rule_version, subject,
                                          reported_outcome, observed_at, coverage, coverage_reason,
                                          evaluation)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(workspace)
    .bind(&check_id)
    .bind(rule_id)
    .bind(definition.version)
    .bind(&plural)
    .bind(status(result.outcome()))
    .bind(evaluation.collected_at)
    .bind(if read {
        ResultCoverage::Complete
    } else {
        ResultCoverage::Incomplete
    })
    .bind(shortfall)
    .bind(Json(&evaluation))
    .execute(connection)
    .await?;
    Ok(())
}

/// Judges every custom test whose data changed since its last result, on every poll.
pub async fn run_schedule(pool: PgPool) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = run_due(&pool).await {
            tracing::warn!(%error, "Custom tests on connected data could not run");
        }
    }
}

/// One pass over every test in use, each in its own transaction so one that fails does not stop
/// the others. Returns how many recorded a result.
pub async fn run_due(pool: &PgPool) -> Result<usize, sqlx::Error> {
    let tests: Vec<(String, String)> = sqlx::query_as(
        "SELECT workspace_id, id FROM custom_rules
         WHERE conditions IS NOT NULL AND retired_at IS NULL
         ORDER BY workspace_id, id",
    )
    .fetch_all(pool)
    .await?;
    let mut recorded = 0;
    for (workspace, rule_id) in tests {
        let mut tx = pool.begin().await?;
        match run(&mut tx, &workspace, &rule_id).await {
            Ok(created) => {
                tx.commit().await?;
                recorded += usize::from(created);
            }
            Err(error) => {
                tracing::warn!(%error, rule_id, "A custom test on connected data could not run");
            }
        }
    }
    Ok(recorded)
}

/// How many resources the collection holds.
pub(super) async fn listed(
    connection: &mut PgConnection,
    workspace: &str,
    source: Source,
    collected: &Collected,
) -> Result<i64, sqlx::Error> {
    if let Some(sent) = &collected.sent {
        return Ok(i64::from(sent.record_count));
    }
    if source == Source::People {
        return Ok(i64::try_from(collected.people.len()).unwrap_or(i64::MAX));
    }
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) {COLLECTED_ASSETS} AND asset.state = 'active'"
    )))
    .bind(workspace)
    .bind(source.provider().as_str())
    .bind(source.kind())
    .bind(&collected.sources)
    .fetch_one(connection)
    .await
}
