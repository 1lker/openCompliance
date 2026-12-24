//! The resources members left out of the tests, each with a reason, as one account's run reads
//! them. A test drops them from what a listing returned before it judges anything, so none of them
//! can make it pass or fail, and the run records which ones each test left out. A test whose every
//! resource is left out is not applicable, as it is in an account that holds none.
//!
//! The decision itself is an entry of the asset's history (`asset_left_out_of_tests` in the
//! database). `asset_inventory::LEAVES_TESTS` names the kinds of resource that can be left out.

use std::{
    collections::BTreeSet,
    sync::{Mutex, PoisonError},
};

use sqlx::{FromRow, PgConnection};

use super::collect::Evaluation;
use crate::{asset_inventory, connector_contract::RuleIdentity};

/// The names of left-out resources the evidence of one test spells out; it counts the rest.
const NAMED_RESOURCES: usize = 20;
/// The kind of resource whose names are unique across Regions.
const BUCKETS: &str = "S3";

/// One resource left out, as the inventory knows it.
#[derive(Clone, Debug, FromRow)]
pub(crate) struct Resource {
    pub(crate) asset_id: i64,
    /// The decision, as the entry of the asset's history.
    pub(crate) event_id: i64,
    /// The account that holds it.
    pub(crate) account: String,
    pub(crate) service: String,
    pub(crate) region: String,
    /// The name or ID its listing gives it.
    pub(crate) id: String,
    /// The name a person reads.
    pub(crate) name: String,
}

impl Resource {
    fn is(&self, service: &str, region: &str, id: &str) -> bool {
        self.service == service
            && self.id == id
            && (service == BUCKETS || self.region.eq_ignore_ascii_case(region))
    }
}

/// The resources left out in one account, and which test met which of them during a run.
#[derive(Debug, Default)]
pub(crate) struct LeftOut {
    resources: Vec<Resource>,
    /// Rule IDs with the position of the resource in `resources`.
    met: Mutex<BTreeSet<(&'static str, usize)>>,
}

/// A run in which nothing is left out.
pub(crate) static NOTHING: LeftOut = LeftOut {
    resources: Vec::new(),
    met: Mutex::new(BTreeSet::new()),
};

impl LeftOut {
    pub(crate) fn new(resources: Vec<Resource>) -> Self {
        Self {
            resources,
            met: Mutex::default(),
        }
    }

    /// The resources of a listing that `rules` judge: those of `listed` nobody left out. Each one
    /// left out is noted for every one of `rules`.
    pub(crate) fn keep<T>(
        &self,
        rules: &[RuleIdentity],
        (service, region): (&str, &str),
        listed: Vec<T>,
        id: impl Fn(&T) -> &str,
    ) -> Vec<T> {
        if self.resources.is_empty() {
            return listed;
        }
        let mut met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        listed
            .into_iter()
            .filter(|item| {
                let found = self
                    .resources
                    .iter()
                    .position(|resource| resource.is(service, region, id(item)));
                if let Some(position) = found {
                    met.extend(rules.iter().map(|rule| (rule.id, position)));
                }
                found.is_none()
            })
            .collect()
    }

    /// Whether a resource is left out, for a test that judges another resource by it.
    pub(crate) fn holds(&self, service: &str, region: &str, id: &str) -> bool {
        self.resources
            .iter()
            .any(|resource| resource.is(service, region, id))
    }

    /// The resources the test `rule` left out in this run.
    pub(crate) fn of(&self, rule: &str) -> Vec<&Resource> {
        self.met
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(met, _)| *met == rule)
            .map(|(_, position)| &self.resources[*position])
            .collect()
    }

    /// Puts a fact that names the resources left out first in the evidence of each test that left
    /// some out, so the counts after it read as those of the resources tested.
    pub(crate) fn describe(&self, evaluations: &mut [(RuleIdentity, Evaluation)]) {
        for (rule, evaluation) in evaluations {
            let left_out = self.of(rule.id);
            if left_out.is_empty() {
                continue;
            }
            let mut named: Vec<String> = left_out
                .iter()
                .take(NAMED_RESOURCES)
                .map(|resource| {
                    format!(
                        "{} {} ({})",
                        resource.service, resource.name, resource.region
                    )
                })
                .collect();
            if left_out.len() > NAMED_RESOURCES {
                named.push(format!("{} more", left_out.len() - NAMED_RESOURCES));
            }
            evaluation.left_out(format!(
                "Left out of this test by a member's decision: {}. The rest of this evidence is about the other resources.",
                named.join("; ")
            ));
        }
    }
}

/// Every resource of the workspace's AWS accounts that a member left out of the tests and AWS
/// still lists.
pub(crate) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Resource>, sqlx::Error> {
    sqlx::query_as(
        "SELECT asset.id AS asset_id, decision.event_id,
                split_part(asset.source, '/', 1) AS account,
                asset.details->>'service' AS service,
                split_part(asset.source, '/', 2) AS region,
                (regexp_match(asset.provider_id, '[^:/]+$'))[1] AS id, asset.name
         FROM assets asset
         CROSS JOIN LATERAL (
             SELECT asset_left_out_of_tests(asset.workspace_id, asset.id) AS event_id
         ) decision
         WHERE asset.workspace_id = $1 AND asset.provider = 'aws' AND asset.kind = 'system'
           AND asset.state IN ('active', 'retired')
           AND asset.details->>'service' = ANY($2)
           AND decision.event_id IS NOT NULL
         ORDER BY asset.id",
    )
    .bind(workspace)
    .bind(asset_inventory::LEAVES_TESTS.as_slice())
    .fetch_all(connection)
    .await
}

/// Records which resources the check `check_id` left out. A task on an earlier failure that tested
/// them can't be proven fixed by it, so a member may close that task without proof while the test
/// no longer fails.
pub(crate) async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
    left_out: &[&Resource],
) -> Result<(), sqlx::Error> {
    if !left_out.is_empty() {
        let (assets, events): (Vec<i64>, Vec<i64>) = left_out
            .iter()
            .map(|resource| (resource.asset_id, resource.event_id))
            .unzip();
        sqlx::query(
            "INSERT INTO connector_check_left_out (workspace_id, check_id, asset_id, event_id)
             SELECT $1, $2, * FROM unnest($3::bigint[], $4::bigint[])
             ON CONFLICT DO NOTHING",
        )
        .bind(workspace)
        .bind(check_id)
        .bind(assets)
        .bind(events)
        .execute(&mut *connection)
        .await?;
    }
    // The run may close a task without proof only when it stands on less than the failure did.
    sqlx::query(
        "WITH followed AS (
             SELECT DISTINCT task.failure_check_id AS check_id,
                    head.status NOT IN ('failed', 'insufficient_evidence')
                        AND connector_check_leaves_out_more($1, $2, task.failure_check_id) AS stands_on_less,
                    head.status = 'insufficient_evidence' AS unknown
             FROM checks head
             JOIN connector_check_records latest
               ON (latest.workspace_id, latest.check_id) = (head.workspace_id, head.id)
             JOIN connector_check_records failure
               ON (failure.workspace_id, failure.provider, failure.rule_id, failure.target_id)
                = (latest.workspace_id, latest.provider, latest.rule_id, latest.target_id)
             JOIN remediation_tasks task
               ON (task.workspace_id, task.failure_check_id) = (failure.workspace_id, failure.check_id)
             WHERE (head.workspace_id, head.id) = ($1, $2)
               AND task.source_kind = 'connector_check' AND task.verified_at IS NULL
         ), ended AS (
             DELETE FROM removed_connector_check_records marker USING followed
             WHERE (marker.workspace_id, marker.check_id) = ($1, followed.check_id)
               AND marker.record IS NULL AND NOT followed.stands_on_less AND NOT followed.unknown
         )
         INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
         SELECT $1, check_id, 'aws', statement_timestamp() FROM followed WHERE stands_on_less
         ON CONFLICT (workspace_id, check_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(check_id)
    .execute(connection)
    .await?;
    Ok(())
}
