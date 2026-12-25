//! The resources members left out of the tests, each with a reason, as one account's run reads
//! them. A test drops them from what a listing returned before it judges anything, so none of them
//! can make it pass or fail, and the run records which ones each test left out. A test whose every
//! resource is left out is not applicable, as it is in an account that holds none.
//!
//! The decision itself is an entry of the asset's history (`asset_left_out_of_tests` in the
//! database). `asset_inventory::LEAVES_TESTS` names the kinds of resource that can be left out.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, PoisonError},
};

use sqlx::{FromRow, PgConnection};

use super::{collect::Evaluation, sdk::inventory::CLOUDFRONT};
use crate::{
    asset_inventory,
    connector_contract::{Collection, RuleIdentity, store::LeftOutAsset},
};

/// The names of left-out resources the evidence of one test spells out; it counts the rest.
const NAMED_RESOURCES: usize = 20;
/// The kind of resource whose names are unique across Regions.
const BUCKETS: &str = "S3";
/// The service of the servers that tests also meet in what another service says about them, by an
/// ID no other server has.
pub(crate) const SERVERS: &str = "EC2";
pub(crate) const KUBERNETES: &str = "EKS";
const FUNCTIONS: &str = "Lambda";

/// The Lambda function or Kubernetes cluster an ARN is about, as its service, Region, account and
/// name. A function's ARN may end in a version, and a node group is part of its cluster.
fn named_in(arn: &str) -> Option<(&'static str, &str, &str, &str)> {
    let mut parts = arn.splitn(6, ':').skip(2);
    let (service, region, account, resource) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let (service, name) = match service {
        "lambda" => (
            FUNCTIONS,
            resource.strip_prefix("function:")?.split(':').next()?,
        ),
        "eks" => (
            KUBERNETES,
            resource
                .strip_prefix("cluster/")
                .or_else(|| resource.strip_prefix("nodegroup/"))?
                .split('/')
                .next()?,
        ),
        _ => return None,
    };
    Some((service, region, account, name))
}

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

/// What the records of failed runs call a resource of each service, before its Region and ID.
const FAILING_KINDS: [(&str, &[&str]); 8] = [
    (SERVERS, &["ec2-instance", "managed-server"]),
    (KUBERNETES, &["EKS"]),
    (FUNCTIONS, &["lambda-function", "function"]),
    ("EFS", &["efs-file-system"]),
    ("ElastiCache", &["elasticache-replication-group"]),
    ("OpenSearch", &["opensearch-domain"]),
    ("Redshift", &["redshift-cluster"]),
    (CLOUDFRONT, &["cloudfront-distribution"]),
];

impl Resource {
    /// Whether `failed`, as the record of a failed run names it, is this resource.
    fn failed_as(&self, failed: &str) -> bool {
        let Some((kind, rest)) = failed.split_once('/') else {
            return false;
        };
        if kind == "s3-bucket" {
            return self.is(BUCKETS, "", rest);
        }
        let Some((region, id)) = rest.split_once('/') else {
            return false;
        };
        if let Some((service, region, account, name)) = named_in(id) {
            return self.account == account && self.is(service, region, name);
        }
        if kind == "rds" {
            let label = match self.service.as_str() {
                "RDS" => "DB instance",
                "RDS cluster" => "DB cluster",
                _ => return false,
            };
            return self.region.eq_ignore_ascii_case(region)
                && id.starts_with(&format!("{label} {} (", self.id));
        }
        FAILING_KINDS
            .iter()
            .any(|(service, kinds)| kinds.contains(&kind) && self.is(service, region, id))
    }

    fn is(&self, service: &str, region: &str, id: &str) -> bool {
        self.service == service
            && self.id == id
            && (service == BUCKETS || self.region.eq_ignore_ascii_case(region))
    }
}

/// What a test left out along with a resource.
#[derive(Debug, Default)]
struct Met {
    /// What it would fail on.
    parts: BTreeSet<String>,
    /// Everything a failure of the test names that isn't the resource itself, such as its volumes.
    belongings: BTreeSet<String>,
}

/// The resources left out in one account, and which test met which of them during a run.
#[derive(Debug, Default)]
pub(crate) struct LeftOut {
    resources: Vec<Resource>,
    /// Rule IDs with the position of the resource in `resources`, and what else the test left out
    /// with it.
    met: Mutex<BTreeMap<(&'static str, usize), Met>>,
    /// Rule IDs of the tests that judged no single resource.
    alone: Mutex<BTreeSet<&'static str>>,
    /// The positions of the servers EC2 lists as running: a test judges the services only these need.
    running: Mutex<BTreeSet<usize>>,
}

/// A run in which nothing is left out.
pub(crate) static NOTHING: LeftOut = LeftOut {
    resources: Vec::new(),
    met: Mutex::new(BTreeMap::new()),
    alone: Mutex::new(BTreeSet::new()),
    running: Mutex::new(BTreeSet::new()),
};

impl LeftOut {
    pub(crate) fn new(resources: Vec<Resource>) -> Self {
        Self {
            resources,
            met: Mutex::default(),
            alone: Mutex::default(),
            running: Mutex::default(),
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
        self.keep_each(|_| rules, (service, region), listed, id)
    }

    /// Like [`Self::keep`], where the tests that judge an item depend on it. An item whose `id` is
    /// empty is about nothing that can be left out, and stays.
    pub(crate) fn keep_each<'a, T>(
        &self,
        rules: impl Fn(&T) -> &'a [RuleIdentity],
        (service, region): (&str, &str),
        listed: Vec<T>,
        id: impl Fn(&T) -> &str,
    ) -> Vec<T> {
        if self.resources.is_empty() {
            return listed;
        }
        listed
            .into_iter()
            .filter(|item| !self.meet(rules(item), (service, region), id(item), None))
            .collect()
    }

    /// Whether a resource is left out. If so, notes it for every one of `rules`, with `part`: what
    /// these tests leave out along with it and would otherwise fail on.
    pub(crate) fn meet(
        &self,
        rules: &[RuleIdentity],
        (service, region): (&str, &str),
        id: &str,
        part: Option<String>,
    ) -> bool {
        let Some(position) = self
            .resources
            .iter()
            .position(|resource| resource.is(service, region, id))
        else {
            return false;
        };
        let mut met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        for rule in rules {
            met.entry((rule.id, position))
                .or_default()
                .parts
                .extend(part.clone());
        }
        true
    }

    /// Notes what a test that left out a resource would call something of it, were it to fail on that.
    pub(crate) fn belongs(
        &self,
        rules: &[RuleIdentity],
        (service, region): (&str, &str),
        id: &str,
        name: &str,
    ) {
        let position = self.resources.iter().position(|resource| {
            resource.is(service, region, id)
                || named_in(id).is_some_and(|(service, region, account, name)| {
                    resource.account == account && resource.is(service, region, name)
                })
        });
        let Some(position) = position else { return };
        let mut met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        for rule in rules {
            met.entry((rule.id, position))
                .or_default()
                .belongings
                .insert(name.to_owned());
        }
    }

    /// Like [`Self::belongs`], for a service that calls a resource by the last part of its ARN. For a
    /// function that part may be a version, which other functions have too: then nothing is noted.
    pub(crate) fn belongs_by_name(&self, rule: RuleIdentity, arn: &str, id: &str, name: &str) {
        if let Some((service, region, _, resource)) = named_in(arn)
            && (service != FUNCTIONS || resource == id)
        {
            self.belongs(&[rule], (service, region), arn, name);
        }
    }

    /// Whether anything is left out.
    pub(crate) fn any(&self) -> bool {
        !self.resources.is_empty()
    }

    /// The items of another service's answer that `rule` judges: those not about a Lambda function
    /// or Kubernetes cluster left out. The answer may cover other accounts and Regions, where a
    /// resource of the same name is another one, so an item needs the full ARN to be left out.
    pub(crate) fn keep_mentions<T>(
        &self,
        rule: RuleIdentity,
        listed: Vec<T>,
        arn: impl Fn(&T) -> Option<&str>,
    ) -> Vec<T> {
        let mut met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        listed
            .into_iter()
            .filter(|item| {
                let found =
                    arn(item)
                        .and_then(named_in)
                        .and_then(|(service, region, account, name)| {
                            self.resources.iter().position(|resource| {
                                resource.account == account && resource.is(service, region, name)
                            })
                        });
                if let Some(position) = found {
                    met.entry((rule.id, position)).or_default();
                }
                found.is_none()
            })
            .collect()
    }

    /// Whether the test `rule` left something out and `judged`, the number of single resources it
    /// judged in the whole run, is none: then it has nothing to pass on, and what it fails on is a
    /// service. Its record keeps that. `judged` counts every resource a failure can name, but not
    /// a part of a service, such as a detector or an association.
    pub(crate) fn nothing_left(&self, rule: RuleIdentity, judged: usize) -> bool {
        let alone = judged == 0 && !self.of(rule.id).is_empty();
        if alone {
            self.alone
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(rule.id);
        }
        alone
    }

    /// Notes that a left-out server is running.
    pub(crate) fn runs(&self, region: &str, id: &str) {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(
                self.resources
                    .iter()
                    .position(|resource| resource.is(SERVERS, region, id)),
            );
    }

    /// Every resource the run leaves out wherever it meets it, with what of `failed` it is.
    pub(crate) fn held(&self, failed: &[String]) -> Vec<LeftOutAsset> {
        self.resources
            .iter()
            .map(|resource| LeftOutAsset {
                asset_id: resource.asset_id,
                event_id: resource.event_id,
                parts: Vec::new(),
                alone: false,
                failed: failed
                    .iter()
                    .filter(|name| resource.failed_as(name))
                    .cloned()
                    .collect(),
            })
            .collect()
    }

    /// What the test `rule` left out in this run, as its record keeps it, with what of `failed`, the
    /// names earlier runs of the test failed on, each resource is or has.
    pub(crate) fn recorded(&self, rule: &str, failed: &[String]) -> Vec<LeftOutAsset> {
        let alone = self
            .alone
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(rule);
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        self.met
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|((met, _), _)| *met == rule)
            .map(|((_, position), met)| LeftOutAsset {
                asset_id: self.resources[*position].asset_id,
                event_id: self.resources[*position].event_id,
                parts: met.parts.iter().cloned().collect(),
                failed: failed
                    .iter()
                    .filter(|name| {
                        self.resources[*position].failed_as(name) || met.belongings.contains(*name)
                    })
                    .cloned()
                    .collect(),
                alone: alone
                    && (self.resources[*position].service != SERVERS || running.contains(position)),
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
            .keys()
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
           AND asset.state = 'active'
           AND asset.details->>'service' = ANY($2)
           AND decision.event_id IS NOT NULL
         ORDER BY asset.id",
    )
    .bind(workspace)
    .bind(asset_inventory::LEAVES_TESTS.as_slice())
    .fetch_all(connection)
    .await
}

/// Everything earlier runs of the test of `collection` failed on, as their records name it.
pub(crate) async fn failed_before(
    connection: &mut PgConnection,
    workspace: &str,
    collection: &Collection,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT unnest(connector_check_failing_resources(failure.record))
         FROM connector_check_records failure
         JOIN checks ON (checks.workspace_id, checks.id) = (failure.workspace_id, failure.check_id)
         WHERE (failure.workspace_id, failure.provider, failure.rule_id, failure.target_id)
               = ($1, 'aws', $2, $3)
           AND checks.status = 'failed'",
    )
    .bind(workspace)
    .bind(collection.rule.id)
    .bind(&collection.target.id)
    .fetch_all(connection)
    .await
}

/// Follows the check `check_id` with the tasks on earlier failures of its test. While such a failure
/// is over but not proven fixed, because the pass that ended it left resources out or did not test
/// again what had failed ([`super::untested`]), a member may close its task without proof, also when
/// the test has failed on something else since.
pub(crate) async fn follow(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH followed AS (
             SELECT DISTINCT task.failure_check_id AS check_id,
                    connector_check_over($1, task.failure_check_id)
                        AND connector_check_fixed_by($1, task.failure_check_id) IS NULL AS unproven
             FROM connector_check_records latest
             JOIN connector_check_records failure
               ON (failure.workspace_id, failure.provider, failure.rule_id, failure.target_id)
                = (latest.workspace_id, latest.provider, latest.rule_id, latest.target_id)
             JOIN remediation_tasks task
               ON (task.workspace_id, task.failure_check_id) = (failure.workspace_id, failure.check_id)
             WHERE (latest.workspace_id, latest.check_id) = ($1, $2)
               AND task.source_kind = 'connector_check' AND task.verified_at IS NULL
         ), ended AS (
             DELETE FROM removed_connector_check_records marker USING followed
             WHERE (marker.workspace_id, marker.check_id) = ($1, followed.check_id)
               AND marker.left_out AND NOT followed.unproven
         )
         INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at, left_out)
         SELECT $1, check_id, 'aws', statement_timestamp(), true FROM followed WHERE unproven
         ON CONFLICT (workspace_id, check_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(check_id)
    .execute(connection)
    .await?;
    Ok(())
}
