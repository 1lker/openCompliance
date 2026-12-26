//! Judging a custom test against the data the connectors last collected, and recording the result
//! the way a connector's own test records its run. The latest collection has to be complete and
//! recent: anything else is insufficient evidence, whatever the resources listed before say.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use super::{
    conditions::{Condition, Conditions, Fact, Verdict},
    source::{Field, Source},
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
    control_register::PAGE_SIZE,
};

/// The version of the judging a receipt names.
const COLLECTOR_VERSION: &str = "custom-test@1";

/// One resource and how the test judges it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomTestResource)]
pub struct Resource {
    /// The resource's record in the asset inventory.
    pub asset_id: String,
    pub name: String,
    /// The AWS account that holds it; none for a resource of another source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub verdict: Verdict,
    /// The conditions it does not meet, or that its facts leave open.
    pub conditions: Vec<Condition>,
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
    /// Resources the source lists.
    pub listed: usize,
    /// Those the test applies to: passed, failed and undecided together.
    pub applies: usize,
    pub passed: usize,
    pub failed: usize,
    pub undecided: usize,
    /// The first resources, failed ones first, then undecided ones. A preview adds passed ones.
    pub resources: Vec<Resource>,
}

/// An evaluation with everything its receipt needs.
pub(super) struct Judged {
    pub evaluation: Evaluation,
    pub outcome: Outcome,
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
        }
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

/// The state of a source's latest collection.
#[derive(FromRow)]
pub(super) struct Collected {
    pub collected_at: DateTime<Utc>,
    pub complete: bool,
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

/// The latest collection of `source`, or `None` when it was never collected or its connector is
/// gone since ([`source_gone`]). A listing the latest collection no longer reads, such as a region
/// taken out of the selection, does not count.
pub(super) async fn collected(
    connection: &mut PgConnection,
    workspace: &str,
    source: Source,
) -> Result<Option<Collected>, sqlx::Error> {
    let disconnected = source_gone("$1", "$2", "attempted_at", "statement_timestamp()");
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
    .await
}

/// Whether the collection is older than a connector test's result may be to still count.
fn outdated(collected: &Collected) -> bool {
    Utc::now() - collected.collected_at > Duration::days(i64::from(PASS_COUNTS_DAYS))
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

/// Judges every resource of the source's latest collection; `None` when there is none.
pub(super) async fn judge(
    connection: &mut PgConnection,
    workspace: &str,
    conditions: &Conditions,
) -> Result<Option<Judged>, sqlx::Error> {
    let source = conditions.source;
    let Some(collected) = collected(connection, workspace, source).await? else {
        return Ok(None);
    };
    let decided_at = decided_at(connection, workspace, source, &collected).await?;
    let names = account_names(connection, workspace, source).await?;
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

    let mut evaluation = Evaluation {
        collected_at: collected.collected_at,
        complete: collected.complete,
        unread_accounts: collected
            .unread
            .iter()
            .map(|account| account_name(&names, account))
            .collect(),
        outdated: outdated(&collected),
        decided_at,
        listed: assets.len(),
        applies: 0,
        passed: 0,
        failed: 0,
        undecided: 0,
        resources: Vec::new(),
    };
    let mut failing = Vec::new();
    for asset in &assets {
        let (verdict, open) =
            conditions.judge(|condition| asset.fact(condition), collected.collected_at);
        match verdict {
            Verdict::LeftOut => continue,
            Verdict::Passed => evaluation.passed += 1,
            Verdict::Undecided => evaluation.undecided += 1,
            Verdict::Failed => {
                evaluation.failed += 1;
                failing.push(FailingResource::new(&asset.provider_id, &asset.name));
            }
        }
        evaluation.applies += 1;
        evaluation.resources.push(Resource {
            asset_id: asset.id.clone(),
            name: asset.name.clone(),
            account: (source.provider() == Provider::Aws)
                .then(|| asset.source.split('/').next())
                .flatten()
                .map(|account| account_name(&names, account)),
            verdict,
            conditions: open,
        });
    }
    evaluation
        .resources
        .sort_by_key(|resource| match resource.verdict {
            Verdict::Failed => 0,
            Verdict::Undecided => 1,
            _ => 2,
        });
    evaluation.resources.truncate(PAGE_SIZE);
    let outcome = if !evaluation.complete || evaluation.outdated {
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
    Ok(Some(Judged {
        evaluation,
        outcome,
        failing,
    }))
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

/// What the latest collection left unread, naming the first AWS accounts it did not read whole.
fn not_whole(evaluation: &Evaluation) -> String {
    let unread = &evaluation.unread_accounts;
    let named = unread[..unread.len().min(UNREAD_ACCOUNTS_NAMED)].join(", ");
    match unread.len().saturating_sub(UNREAD_ACCOUNTS_NAMED) {
        _ if unread.is_empty() => "The latest collection did not read the whole source.".to_owned(),
        0 => format!("The latest collection did not read all of {named}."),
        more => format!("The latest collection did not read all of {named} and {more} more."),
    }
}

fn summary(evaluation: &Evaluation, plural: &str) -> String {
    let judged = format!(
        "{} {plural} listed; the test applies to {}: {} passed, {} failed, {} undecided.",
        evaluation.listed,
        evaluation.applies,
        evaluation.passed,
        evaluation.failed,
        evaluation.undecided
    );
    if !evaluation.complete {
        format!("{} Before it: {judged}", not_whole(evaluation))
    } else if evaluation.outdated {
        format!("The latest collection is too old to count. In it: {judged}")
    } else {
        judged
    }
}

/// Judges the test `rule_id` in the caller's transaction and records the result, unless nothing
/// changed since its last one: no newer collection, none grown too old, no member's change to a resource and no newer
/// version. A retired test, one a script reports and a source without a collection record nothing.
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
    let source = definition.conditions.source;
    let Some(collected) = collected(connection, workspace, source).await? else {
        return Ok(false);
    };
    let decided = decided_at(connection, workspace, source, &collected).await?;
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
    if last.is_some_and(|(version, last)| {
        version == definition.version
            && last.collected_at == collected.collected_at
            && last.complete == collected.complete
            && last.unread_accounts.len() == collected.unread.len()
            && last.decided_at == decided
            && last.outdated == outdated(&collected)
    }) {
        return Ok(false);
    }
    let Some(judged) = judge(connection, workspace, &definition.conditions).await? else {
        return Ok(false);
    };
    record(connection, workspace, rule_id, &definition, judged).await?;
    Ok(true)
}

async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    rule_id: &str,
    definition: &Definition,
    judged: Judged,
) -> Result<(), sqlx::Error> {
    let Judged {
        mut evaluation,
        outcome,
        failing,
    } = judged;
    evaluation
        .resources
        .retain(|resource| resource.verdict != Verdict::Passed);
    let source = definition.conditions.source;
    let (_, plural) = source.names();
    // The database keeps microseconds: a finer time would read back as another one.
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *connection)
        .await?;
    let description = summary(&evaluation, plural);
    let fact = |key: String, label: &str, detail: String, observed_at| Observation {
        key,
        label: label.to_owned(),
        detail,
        source: "Open Compliance asset inventory".to_owned(),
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
    observations.extend(evaluation.resources.iter().map(|resource| {
        let conditions: Vec<String> = resource
            .conditions
            .iter()
            .map(Condition::sentence)
            .collect();
        let conditions = conditions.join("; ");
        let found = if resource.verdict == Verdict::Failed {
            format!("Not met: {conditions}.")
        } else {
            format!("Not reported by the source: {conditions}.")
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
    let read = evaluation.complete && !evaluation.outdated;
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
                id: "asset-inventory".to_owned(),
                name: plural.to_owned(),
            },
            run: ImportedCollectionRun {
                requested_scope: vec![plural.to_owned()],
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
    .bind(plural)
    .bind(status(result.outcome()))
    .bind(evaluation.collected_at)
    .bind(if read {
        ResultCoverage::Complete
    } else {
        ResultCoverage::Incomplete
    })
    .bind((!read).then(|| {
        if evaluation.complete {
            "The latest collection is too old to count.".to_owned()
        } else {
            not_whole(&evaluation)
        }
    }))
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
